//! `clean inspect`: the inspection of one reviewed rule, and the roots of
//! the rules that search the projects of the user.
//!
//! The command is read-only. It reads the configuration proposal, the
//! directories below the roots, the tracked-configs directory of mise, the
//! process table, and the output of the read-only Git queries of the rules.
//! It writes no file, makes no plan, and removes nothing
//! (`docs/INTERFACES.md` section 4).

use std::path::{Path, PathBuf};

use serde::Serialize;
use svalnir_agent::apps::{MeasureLimits, SizeReading};
use svalnir_agent::client::cleanup::{self, MiseRequest, ProjectRoots};
use svalnir_agent::protection::ProtectedLocations;
use svalnir_agent::rules::app_caches::{
    APP_CACHE_RULE_ID, AppCacheHost, AppCacheInspection, AppCacheRootOutcome, AppCacheUnitOutcome,
    OwnerEvidence,
};
use svalnir_agent::rules::cache_variables::{VariableNote, variable_note};
use svalnir_agent::rules::caches::{
    CacheInspection, CacheMeasurement, InspectionHost, InspectionLimits, RootOutcome, UnitOutcome,
};
use svalnir_agent::rules::clear::{
    ClearRootEntry, EDITOR_WORKSPACE_STORAGE_RULE_ID, FolderState, RootSource as ClearRootSource,
    VersionEntry, VersionMark, WorkspaceFolder, XCODE_DEVICE_SUPPORT_RULE_ID, device_support_marks,
    is_inventory_rule, version_entry, workspace_folder,
};
use svalnir_agent::rules::models::{
    BlobBytes, MODEL_STORE_RULE_ID, ModelStoreInspection, StoreOutcome,
};
use svalnir_agent::rules::producers::{MAX_PRODUCER_EXECUTABLE_BYTES, OwnerInspection};
use svalnir_agent::rules::projects::RecencyState;
use svalnir_agent::rules::projects::unexplained::{self, UnexplainedReport};
use svalnir_agent::rules::projects::{
    ArgumentRootError, MiseDiscovery, MiseState, PROJECT_RULE_ID, PaseoAgents, ProjectInspection,
    ProjectUnitOutcome, RootKind, RootSource, SearchRootEntry, SearchRootOutcome, SearchRootReport,
    SuggestedRoot, argument_root, suggest_roots,
};
use svalnir_agent::rules::projects_view::ProjectsView;
use svalnir_agent::rules::worktrees::{
    Evidence, Landed, WorktreeInspection, WorktreeVerdict, removal_mark_label,
};
use svalnir_agent::rules::{
    DiscoveryHost, EvictionDiscovery, ReviewedRules, RootResult, SharedEnvironment, SkipReason,
};
use svalnir_agent::scan::{CancellationToken, PrivateBytes, WallScanClock};
use svalnir_core::config::ValidatedConfig;
use svalnir_core::file::LosslessPath;
use svalnir_core::process::Uid;
use svalnir_core::quantity::Bytes;
use svalnir_core::rule::RuleRegistry as _;

use super::config::{self, Proposal};
use super::evict::DiscoveryView;
use super::session;
use super::{CommandFailure, Invocation};
use crate::cli::{CleanInspectArgs, ProjectRootArgs, ProposalOption};
use crate::environment::Environment;
use crate::output::{ErrorBody, ErrorFamily, ErrorStage, ExitStatus, Kind};
use crate::text::{human_bytes, put_line};

/// The identity of the rule of the linked Git worktrees.
const WORKTREE_RULE_ID: &str = "git.linked-worktree";

/// The error of a project option with a command or a rule that does not
/// take it.
pub(crate) fn option_not_accepted() -> ErrorBody {
    ErrorBody::new(
        "option_not_accepted",
        ErrorFamily::Request,
        ErrorStage::Arguments,
        "`--root`, `--no-mise`, `--include-active`, `--allow-unmarked`, and `--min-size` are options of `--mode evict --rule project.dependency-directory`, `--device` is an option of `--mode owner --rule simulator.devices`, and `clean inspect` takes `--root` and `--no-mise` for the rules that search projects and `--allow-unmarked` for `project.dependency-directory`; the command made no change",
    )
    .with_fields(&[
        "root",
        "no_mise",
        "include_active",
        "allow_unmarked",
        "min_size",
        "device",
    ])
}

/// Refuses the project options of `clean plan` for a mode or a rule that
/// does not take them.
///
/// # Errors
///
/// Returns `option_not_accepted`.
pub(crate) fn check_plan_options(arguments: &crate::cli::CleanPlanArgs) -> Result<(), ErrorBody> {
    if arguments.local_trash.operation.is_some() && arguments.mode != crate::cli::CleanMode::Restore
    {
        return Err(option_not_accepted());
    }
    if arguments.local_trash.trash && arguments.mode != crate::cli::CleanMode::Permanent {
        return Err(option_not_accepted());
    }
    let evict: bool = arguments.mode == crate::cli::CleanMode::Evict;
    // A preset with no `--rule` can select `project.dependency-directory`.
    let preset_rules: bool = evict && arguments.rule.is_none() && arguments.profile.is_some();
    let project_rule: bool =
        evict && (arguments.rule.as_deref() == Some(PROJECT_RULE_ID) || preset_rules);
    if arguments.until_available.is_some() && !preset_rules {
        return Err(option_not_accepted());
    }
    let project_options: bool = !arguments.projects.roots.is_empty()
        || arguments.projects.no_mise
        || arguments.include_active
        || arguments.allow_unmarked
        || arguments.min_size.is_some();
    if project_options && !project_rule {
        return Err(option_not_accepted());
    }
    let worktree_rule: bool = arguments.mode == crate::cli::CleanMode::Trash
        && arguments.rule.as_deref() == Some(super::worktree::WORKTREE_RULE_ID);
    if (arguments.worktree.path.is_some() || arguments.worktree.with_work) && !worktree_rule {
        return Err(option_not_accepted());
    }
    let device_rule: bool = arguments.mode == crate::cli::CleanMode::Owner
        && arguments.rule.as_deref() == Some("simulator.devices");
    if arguments.device.is_some() && !device_rule {
        return Err(option_not_accepted());
    }
    let runtime_rule: bool = arguments.mode == crate::cli::CleanMode::Owner
        && arguments.rule.as_deref() == Some("simulator.runtimes");
    if arguments.runtime.is_some() && !runtime_rule {
        return Err(option_not_accepted());
    }
    Ok(())
}

fn search_root_error(error: ArgumentRootError, path: &Path) -> ErrorBody {
    ErrorBody::new(
        match error {
            ArgumentRootError::NotFound => "search_root_not_found",
            _ => "invalid_search_root",
        },
        ErrorFamily::Request,
        ErrorStage::Arguments,
        format!(
            "the root `{}` is not accepted ({}): a root is an existing directory below the home directory, and not the home directory; the command made no change",
            path.display(),
            error.as_str()
        ),
    )
    .with_fields(&["root"])
}

/// The error of a request with no root for a rule that searches projects.
pub(crate) fn no_search_roots() -> ErrorBody {
    ErrorBody::new(
        "no_search_roots",
        ErrorFamily::Request,
        ErrorStage::Arguments,
        "the rule has no root: name one with `--root PATH`, set `[cleanup.projects].search_roots`, or let mise record a project; the command made no change",
    )
    .with_fields(&["root"])
}

fn home_unknown() -> ErrorBody {
    ErrorBody::new(
        "home_directory_unavailable",
        ErrorFamily::Native,
        ErrorStage::Dispatch,
        "the home directory of the user is not known, so no root below it can be resolved; the command made no change",
    )
}

/// The roots of a request: `[cleanup.projects].search_roots`, each
/// `--root`, and, when `with_mise` is true and `--no-mise` is not given,
/// the project roots that mise records ([`cleanup::project_roots`]).
///
/// # Errors
///
/// Returns an error for a `--root` that is not an existing directory below
/// the home directory, for too many roots, and for a home directory that is
/// not known.
pub(crate) fn project_roots(
    environment: &Environment,
    config: &ValidatedConfig,
    arguments: &ProjectRootArgs,
    locations: &ProtectedLocations,
    with_mise: bool,
) -> Result<ProjectRoots, ErrorBody> {
    let home: &Path = locations.home_directory().ok_or_else(home_unknown)?;
    let mut entries: Vec<SearchRootEntry> = Vec::with_capacity(arguments.roots.len());
    for root in &arguments.roots {
        let absolute: PathBuf = environment.resolve(root, &["root"])?;
        let relative: PathBuf =
            argument_root(&absolute, home).map_err(|error| search_root_error(error, root))?;
        entries.push(SearchRootEntry {
            relative,
            kind: RootKind::Search,
            source: RootSource::Argument,
        });
    }
    cleanup::project_roots(
        config,
        home,
        entries,
        MiseRequest {
            read: with_mise && !arguments.no_mise,
            state_home: environment.xdg_state_home.as_deref(),
            config_home: environment.xdg_config_home.as_deref(),
        },
        session::current_uid(),
    )
    .map_err(|_| {
        ErrorBody::new(
            "too_many_search_roots",
            ErrorFamily::Request,
            ErrorStage::Arguments,
            "the request has more than 16 search roots or more than 256 project roots; name fewer roots or give `--no-mise`; the command made no change",
        )
        .with_fields(&["root"])
    })
}

/// The result of `clean inspect`.
#[derive(Debug, Clone, Serialize)]
struct InspectView {
    /// The rule that the command inspected.
    rule: String,
    /// `project`, `cache`, `worktree`, or `owner`. A cache rule with an
    /// owner operation is `cache` and has `owner` too.
    kind: &'static str,
    /// The read of mise, for a rule that searches projects.
    mise: Option<MiseDiscovery>,
    projects: Option<ProjectInspection>,
    cache: Option<CacheInspection>,
    worktrees: Option<WorktreeInspection>,
    /// The inspection of a clear rule.
    #[serde(skip_serializing_if = "Option::is_none")]
    clear: Option<ClearInspectView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    discovery: Option<GeneratedView>,
    /// The inventory of the local model stores.
    #[serde(skip_serializing_if = "Option::is_none")]
    models: Option<ModelStoreInspection>,
    /// The owner operation of a rule that has one: the resolved
    /// executable, the scope root, the measured size, the kind, and the
    /// exact command. The inspection runs no command.
    owner: Option<OwnerInspection>,
    /// The inspection of `application.cache-inventory`.
    #[serde(skip_serializing_if = "Option::is_none")]
    application_caches: Option<AppCacheInspection>,
    /// The ignored directories that no layout explains (`--unexplained`).
    #[serde(skip_serializing_if = "Option::is_none")]
    unexplained: Option<UnexplainedReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    environment_note: Option<VariableNote>,
    #[serde(skip_serializing_if = "Option::is_none")]
    paseo_agents: Option<&'static str>,
    note: &'static str,
}

pub(super) const PASEO_HINT: &str = "a trusted Paseo executable exists and the source is off; set [cleanup.projects].paseo_agents = true to read running Paseo agents as project activity";

pub(super) fn paseo_hint(config: &ValidatedConfig, home: Option<&Path>) -> Option<&'static str> {
    PaseoAgents::from_settings(&config.cleanup().projects, home)
        .off_with_trusted_executable()
        .then_some(PASEO_HINT)
}

#[derive(Debug, Clone, Serialize)]
struct GeneratedView {
    roots: Vec<GeneratedRoot>,
    units: Vec<GeneratedUnit>,
    complete: bool,
    lifecycle: String,
}

#[derive(Debug, Clone, Serialize)]
struct GeneratedRoot {
    path: Option<LosslessPath>,
    problem: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct GeneratedUnit {
    path: LosslessPath,
    layout: Option<String>,
    reclaim: Option<cleanup::summary::UnitReclaim>,
    refusals: Vec<String>,
}

impl GeneratedView {
    fn of(record: cleanup::summary::RuleRecord) -> Self {
        let roots = record
            .roots
            .into_iter()
            .map(|root| GeneratedRoot {
                path: root
                    .path
                    .as_deref()
                    .and_then(|path| LosslessPath::from_path(path).ok()),
                problem: root.problem,
            })
            .collect();
        let count = record.units.len();
        let units: Vec<_> = record
            .units
            .into_iter()
            .take(CLEAR_UNIT_LIMIT)
            .filter_map(|unit| {
                Some(GeneratedUnit {
                    path: LosslessPath::from_path(&unit.path).ok()?,
                    layout: unit.layout,
                    reclaim: unit.reclaim,
                    refusals: unit.refusals,
                })
            })
            .collect();
        Self {
            roots,
            complete: record.complete && count == units.len(),
            units,
            lifecycle: record.lifecycle,
        }
    }

    fn render(&self, out: &mut String) {
        put_line!(
            out,
            "  Rule status: {}   Complete: {}",
            self.lifecycle,
            self.complete
        );
        for root in &self.roots {
            let path = root
                .path
                .as_ref()
                .map_or_else(|| "(unresolved)".to_owned(), LosslessPath::display_label);
            put_line!(
                out,
                "  Root: {path}   {}",
                root.problem.as_deref().unwrap_or("examined")
            );
        }
        for unit in &self.units {
            let size = unit.reclaim.map_or_else(
                || "size unknown".to_owned(),
                |value| format!("{} estimated", human_bytes(value.bytes.get())),
            );
            put_line!(
                out,
                "    {}   {size}   {}",
                unit.path.display_label(),
                unit.refusals.join(", ")
            );
        }
    }
}

/// The largest number of units that the inspection of a clear rule lists.
const CLEAR_UNIT_LIMIT: usize = 64;

/// One unit of a clear rule that the discovery found.
#[derive(Debug, Clone, Serialize)]
struct ClearUnitView {
    path: LosslessPath,
    allocated_bytes: u64,
    /// The private allocated bytes of the unit, or the cause that they are
    /// unavailable. The reclaim estimate of the unit uses them when they
    /// are available.
    private_allocated_bytes: PrivateBytes,
    /// The shared parts of the clone families whose members are each in
    /// the unit. Not a reclaim figure.
    complete_family_shared_bytes: PrivateBytes,
    /// The reasons that the unit is not eligible now. Empty for a unit
    /// that each check accepts.
    blockers: Vec<SkipReason>,
    /// The version mark of a unit of `xcode.device-support` among the
    /// units of its platform folder. A report only.
    #[serde(skip_serializing_if = "Option::is_none")]
    mark: Option<VersionMark>,
    #[serde(skip_serializing_if = "Option::is_none")]
    folder: Option<WorkspaceFolder>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<VersionEntry>,
}

/// The inspection of a clear rule (`docs/CLEANUP_RULES.md` section 12,
/// "Clear rules").
#[derive(Debug, Clone, Serialize)]
struct ClearInspectView {
    /// Each root of the rule on this host, with its source.
    resolved_roots: Vec<ClearRootEntry>,
    /// The units that the discovery found, to 64.
    units: Vec<ClearUnitView>,
    /// The number of units that are not in `units`.
    units_omitted: usize,
    /// The sum of the allocated bytes of the units with no blocker. It is
    /// not exclusive storage.
    eligible_allocated_bytes: u64,
    /// The sum of the reclaim estimates of the units with no blocker: the
    /// private allocated bytes of a unit when they are available, and
    /// otherwise its allocated bytes.
    eligible_estimated_bytes: Bytes,
    /// The discovery of the roots, as `clean plan --mode evict` reports it.
    discovery: DiscoveryView,
    /// The data that the rule keeps.
    kept: &'static str,
    /// The consequence of a removal.
    regeneration: &'static str,
    /// Whether the rule has the inspection mode only (`xcode.archives`): no
    /// plan can have its units.
    inspection_only: bool,
}

impl ClearInspectView {
    fn new(
        rule: &svalnir_agent::rules::clear::ClearRule,
        discovery: &EvictionDiscovery,
        resolved_roots: Vec<ClearRootEntry>,
    ) -> Self {
        let mut units: Vec<ClearUnitView> = discovery
            .candidates
            .iter()
            .map(|candidate| ClearUnitView {
                path: candidate.candidate.candidate.path.clone(),
                allocated_bytes: candidate.discovered.measurement.allocated_bytes.get(),
                private_allocated_bytes: candidate.discovered.measurement.private_allocated_bytes,
                complete_family_shared_bytes: candidate
                    .discovered
                    .measurement
                    .complete_family_shared_bytes,
                blockers: candidate.discovered.blockers.clone(),
                mark: None,
                folder: None,
                version: None,
            })
            .collect();
        if is_inventory_rule(rule.spec().id) {
            for unit in &mut units {
                unit.version = version_entry(rule.spec().id, &unit.path.to_path_buf());
            }
        }
        if rule.spec().id == EDITOR_WORKSPACE_STORAGE_RULE_ID {
            for unit in &mut units {
                unit.folder = Some(workspace_folder(&unit.path.to_path_buf()));
            }
        }
        if rule.spec().id == XCODE_DEVICE_SUPPORT_RULE_ID {
            // The skipped units of each root count for the newest version
            // too: a skipped unit is still a version of its folder.
            let skipped: Vec<PathBuf> = discovery
                .roots
                .iter()
                .filter_map(|report| match (&report.path, &report.result) {
                    (Some(root), RootResult::Examined { skipped, .. }) => Some(
                        skipped
                            .iter()
                            .map(|unit| root.join(unit.relative_entry.to_path_buf()))
                            .collect::<Vec<PathBuf>>(),
                    ),
                    _ => None,
                })
                .flatten()
                .collect();
            mark_versions(&mut units, &skipped);
        }
        let eligible_estimated_bytes: Bytes = Bytes::new(
            discovery
                .candidates
                .iter()
                .filter(|candidate| candidate.discovered.blockers.is_empty())
                .fold(0_u64, |sum, candidate| {
                    sum.saturating_add(candidate.discovered.measurement.estimate.bytes.get())
                }),
        );
        let eligible_allocated_bytes: u64 = units
            .iter()
            .filter(|unit| unit.blockers.is_empty())
            .fold(0_u64, |sum, unit| sum.saturating_add(unit.allocated_bytes));
        let units_omitted: usize = units.len().saturating_sub(CLEAR_UNIT_LIMIT);
        Self {
            resolved_roots,
            units: units.into_iter().take(CLEAR_UNIT_LIMIT).collect(),
            units_omitted,
            eligible_allocated_bytes,
            eligible_estimated_bytes,
            discovery: DiscoveryView::new(rule.rule().reference.clone(), discovery),
            kept: rule.spec().kept,
            regeneration: rule.spec().regeneration,
            inspection_only: svalnir_agent::rules::clear::is_inspection_only(rule.spec()),
        }
    }

    fn render(&self, out: &mut String) {
        for root in &self.resolved_roots {
            let source: String = match &root.source {
                ClearRootSource::Default { pattern } => format!("default {pattern}"),
                ClearRootSource::Configuration { file } => format!("configuration {file}"),
                ClearRootSource::Location => {
                    "[[cleanup.caches.locations]] of the configuration".to_owned()
                }
            };
            match (&root.path, root.problem) {
                (Some(path), _) => {
                    put_line!(out, "  Root: {}   from {source}", path.display());
                }
                (None, problem) => put_line!(
                    out,
                    "  Root: (not resolved)   from {source}: {}",
                    problem.unwrap_or("root_not_resolved")
                ),
            }
        }
        for unit in &self.units {
            if unit.blockers.is_empty() {
                put_line!(
                    out,
                    "  Unit: {}   {} allocated, {}{}{}{}",
                    unit.path.display_label(),
                    human_bytes(unit.allocated_bytes),
                    private_label(
                        unit.private_allocated_bytes,
                        unit.complete_family_shared_bytes
                    ),
                    mark_label(unit.mark),
                    folder_label(unit.folder.as_ref()),
                    version_label(unit.version.as_ref())
                );
            } else {
                let reasons: Vec<String> = unit
                    .blockers
                    .iter()
                    .filter_map(|reason| {
                        serde_json::to_value(reason)
                            .ok()
                            .and_then(|value| value.as_str().map(str::to_owned))
                    })
                    .collect();
                put_line!(
                    out,
                    "  Unit: {}   not eligible now: {}{}{}{}",
                    unit.path.display_label(),
                    reasons.join(", "),
                    mark_label(unit.mark),
                    folder_label(unit.folder.as_ref()),
                    version_label(unit.version.as_ref())
                );
            }
        }
        if self.units_omitted > 0 {
            put_line!(out, "  ... and {} more units", self.units_omitted);
        }
        put_line!(
            out,
            "  Eligible now: {} allocated (not exclusive storage), estimate {}",
            human_bytes(self.eligible_allocated_bytes),
            human_bytes(self.eligible_estimated_bytes.get())
        );
        put_line!(out, "  Kept: {}", self.kept);
        if self.inspection_only {
            put_line!(out, "  Why: {}", self.regeneration);
        } else {
            put_line!(out, "  After a removal: {}", self.regeneration);
        }
        self.discovery.render(out);
    }
}

/// The text of a version mark in the text output.
fn mark_label(mark: Option<VersionMark>) -> &'static str {
    match mark {
        None => "",
        Some(VersionMark::Newest) => "   newest of its platform",
        Some(VersionMark::OlderThanNewest) => "   older than the newest of its platform",
        Some(VersionMark::VersionUnknown) => "   version unknown",
    }
}

fn version_label(version: Option<&VersionEntry>) -> String {
    version.map_or_else(String::new, |version| {
        let default: &str = if version.default { "   default" } else { "" };
        match &version.owner_command {
            Some(command) => format!("{default}   owner command: {command}"),
            None => default.to_owned(),
        }
    })
}

fn folder_label(folder: Option<&WorkspaceFolder>) -> String {
    let Some(folder) = folder else {
        return String::new();
    };
    let state: &str = match folder.state {
        FolderState::Present => "present",
        FolderState::Absent => "absent",
        FolderState::NotChecked => "not checked",
    };
    match &folder.uri {
        Some(uri) => format!("   folder {uri}: {state}"),
        None => format!("   folder: {state}"),
    }
}

/// Gives each unit its version mark among the units and the skipped units
/// `skipped` of the same platform folder (the directory above the unit).
fn mark_versions(units: &mut [ClearUnitView], skipped: &[PathBuf]) {
    let name_of = |path: &Path| -> String {
        path.file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned())
    };
    let paths: Vec<PathBuf> = units.iter().map(|unit| unit.path.to_path_buf()).collect();
    for (index, path) in paths.iter().enumerate() {
        let folder: Option<&Path> = path.parent();
        // The names of the folder: this unit first, then the others.
        let mut names: Vec<String> = vec![name_of(path)];
        names.extend(
            paths
                .iter()
                .chain(skipped)
                .filter(|other| *other != path && other.parent() == folder)
                .map(|other| name_of(other)),
        );
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        units[index].mark = device_support_marks(&names).first().copied();
    }
}

const NOTE: &str = "An inspection gives no candidate and removes nothing. Each layout of this build is `proposed`.";

const INSPECTION_ONLY_NOTE: &str = "An inspection gives no authority and removes nothing. This rule has the inspection mode only: no plan can have its units.";

const CLEAR_NOTE: &str = "An inspection gives no authority and removes nothing. A clear rule is manual only: `clean plan --mode evict --include-clear` plans its units when its layout is validated. Each layout of this build is `proposed`.";

fn source_label(source: &RootSource) -> String {
    match source {
        RootSource::Caller => "caller".to_owned(),
        RootSource::Configuration => "configuration".to_owned(),
        RootSource::Argument => "--root".to_owned(),
        RootSource::Mise { config } => format!("mise {}", config.display()),
        RootSource::ToolCatalog { tool } => format!("worktree folder of {tool}"),
    }
}

fn outcome_label(outcome: &SearchRootOutcome) -> String {
    match outcome {
        SearchRootOutcome::Examined(completion) => serde_json::to_value(completion)
            .ok()
            .and_then(|value| value.as_str().map(|text| format!("examined: {text}")))
            .unwrap_or_else(|| "examined".to_owned()),
        SearchRootOutcome::Absent => "absent".to_owned(),
        SearchRootOutcome::Refused(reason) => format!("refused: {reason}"),
        SearchRootOutcome::Covered(reason) => format!("left out: {reason}"),
    }
}

/// The text lines of the roots of a rule that searches projects.
pub(crate) fn render_roots(out: &mut String, roots: &[SearchRootReport]) {
    for root in roots {
        let path: String = root.path.as_ref().map_or_else(
            || root.relative.display().to_string(),
            |path| path.display().to_string(),
        );
        let kind: &str = match root.kind {
            RootKind::Search => "search root",
            RootKind::Project => "project root",
        };
        put_line!(
            out,
            "  Root: {path}   {kind} from {}   {}",
            source_label(&root.source),
            outcome_label(&root.outcome)
        );
    }
}

/// The text line of the read of mise.
pub(crate) fn render_mise(out: &mut String, mise: &MiseDiscovery) {
    let state: String = match mise.state {
        MiseState::Off => "off".to_owned(),
        MiseState::Read => format!(
            "{} project roots, {} links ignored{}",
            mise.roots.len(),
            mise.ignored.len(),
            if mise.truncated { ", truncated" } else { "" }
        ),
        MiseState::Absent => "no tracked-configs directory".to_owned(),
        MiseState::Refused(reason) => format!("refused: {reason}"),
    };
    put_line!(out, "  mise: {}   {state}", mise.directory.display());
}

impl InspectView {
    fn render(&self) -> String {
        let mut out: String = String::new();
        put_line!(out, "Inspection: {}", self.rule);
        if let Some(report) = &self.unexplained {
            render_unexplained(&mut out, report);
        }
        if let Some(mise) = &self.mise {
            render_mise(&mut out, mise);
        }
        if let Some(inspection) = &self.projects {
            render_roots(&mut out, &inspection.roots);
            for unit in &inspection.units {
                let outcome: String = match &unit.outcome {
                    ProjectUnitOutcome::Measured(measurement) => measured_label(measurement),
                    ProjectUnitOutcome::Refused { reason } => format!("refused: {reason}"),
                    ProjectUnitOutcome::RepositoryRefused(refusal) => {
                        format!("refused: {}", refusal.reason.as_str())
                    }
                    ProjectUnitOutcome::Checked => "checked".to_owned(),
                };
                // A unit of an unmarked layout name has no project marker.
                let allowance: String = unit
                    .marker_allowance
                    .map_or_else(String::new, |allowance| format!("   {allowance}"));
                put_line!(
                    out,
                    "  Unit: {}   {}   {outcome}{allowance}",
                    unit.path.display(),
                    unit.layout
                );
            }
        }
        if let Some(inspection) = &self.cache {
            for root in &inspection.roots {
                let path: String = root.path.as_ref().map_or_else(
                    || "(not resolved)".to_owned(),
                    |path| path.display().to_string(),
                );
                let outcome: String = match root.outcome {
                    RootOutcome::Examined => "examined".to_owned(),
                    other => serde_json::to_value(other)
                        .ok()
                        .and_then(|value| value.as_str().map(str::to_owned))
                        .unwrap_or_default(),
                };
                put_line!(out, "  Root: {path}   {outcome}");
                for unit in &root.units {
                    let outcome: String = match &unit.outcome {
                        UnitOutcome::Measured(measurement) => measured_label(measurement),
                        UnitOutcome::Absent => "absent".to_owned(),
                        UnitOutcome::UnsupportedLayout => "unsupported_layout".to_owned(),
                        UnitOutcome::Refused { reason } => format!("refused: {reason}"),
                    };
                    put_line!(out, "    Unit: {}   {outcome}", unit.path.display());
                }
            }
            put_line!(out, "  Owner workflow: {}", inspection.owner_workflow);
        }
        if let Some(inspection) = &self.discovery {
            inspection.render(&mut out);
        }
        if let Some(inspection) = &self.clear {
            inspection.render(&mut out);
        }
        if let Some(inspection) = &self.application_caches {
            render_application_caches(&mut out, inspection);
        }
        if let Some(inspection) = &self.owner {
            render_owner(&mut out, inspection);
        }
        if let Some(inspection) = &self.models {
            render_models(&mut out, inspection);
        }
        if let Some(inspection) = &self.worktrees {
            render_roots(&mut out, &inspection.roots);
            for repository in &inspection.repositories {
                put_line!(
                    out,
                    "  Repository: {}   {} linked worktrees",
                    repository.work_tree.display(),
                    repository.worktrees.len()
                );
                for worktree in &repository.worktrees {
                    put_line!(
                        out,
                        "    {}   {}   {}{}   landed: {}   {}",
                        worktree.name,
                        worktree.path.as_ref().map_or_else(
                            || "(no directory)".to_owned(),
                            |path| path.display().to_string()
                        ),
                        label(&worktree.verdict),
                        if worktree.locked { ", locked" } else { "" },
                        evidence_label(&worktree.landed),
                        removal_mark_label(&worktree.removal_plan)
                    );
                }
            }
        }
        self.render_hints(&mut out);
        put_line!(out, "{}", self.note);
        out
    }

    fn render_hints(&self, out: &mut String) {
        if let Some(note) = &self.environment_note {
            put_line!(out, "Note: {} ({})", note.text, note.variables.join(", "));
        }
        if let Some(hint) = self.paseo_agents {
            put_line!(out, "paseo_agents: {hint}");
        }
    }
}

/// The text of a set of blobs: the number and the logical size, with the
/// allocated size when it is known.
fn blob_label(bytes: &BlobBytes) -> String {
    let allocated: String = bytes.allocated.map_or_else(
        || "allocated unknown".to_owned(),
        |allocated| format!("{} allocated", human_bytes(allocated.get())),
    );
    format!(
        "{} blobs, {} ({allocated})",
        bytes.blobs,
        human_bytes(bytes.logical.get())
    )
}

/// The inventory of the local model stores: each store, then one line for
/// each manifest or revision with its private and shared blobs.
fn render_models(out: &mut String, inspection: &ModelStoreInspection) {
    for store in &inspection.stores {
        let path: String = store.path.as_ref().map_or_else(
            || "(not resolved)".to_owned(),
            |path| path.display().to_string(),
        );
        let outcome: String = match &store.outcome {
            StoreOutcome::Read { entries, .. } => format!("{} entries", entries.len()),
            StoreOutcome::Absent => "absent".to_owned(),
            StoreOutcome::Refused { reason } => format!("refused: {reason}"),
        };
        put_line!(
            out,
            "  Store: {}   {path}   {outcome}   server: {}",
            store.store.name,
            label(&store.server)
        );
        if let StoreOutcome::Read {
            entries,
            unreferenced,
        } = &store.outcome
        {
            for entry in entries {
                let refs: String = if entry.refs.is_empty() {
                    String::new()
                } else {
                    format!("   refs: {}", entry.refs.join(", "))
                };
                put_line!(
                    out,
                    "    {}   private: {}   shared: {}{refs}",
                    entry.name,
                    blob_label(&entry.private),
                    blob_label(&entry.shared)
                );
            }
            put_line!(out, "    No manifest: {}", blob_label(unreferenced));
        }
        put_line!(out, "    Owner workflow: {}", store.store.owner_workflow);
    }
}

/// The private-size text of a unit: the private allocated bytes, or the
/// cause that they are unavailable, and the shared bytes of the complete
/// clone families when there are some.
pub(crate) fn private_label(private: PrivateBytes, family_shared: PrivateBytes) -> String {
    let text: String = match private {
        PrivateBytes::Available { bytes } => {
            format!("{} private allocated", human_bytes(bytes.get()))
        }
        PrivateBytes::Unavailable { cause } => {
            format!("private size unavailable: {}", cause.as_str())
        }
    };
    match family_shared.value().filter(|shared| shared.get() > 0) {
        Some(shared) => format!(
            "{text}, {} more shared in complete clone families (not a reclaim figure)",
            human_bytes(shared.get())
        ),
        None => text,
    }
}

/// The text of a measured unit of an inspection.
fn measured_label(measurement: &CacheMeasurement) -> String {
    format!(
        "measured, {} allocated, {}{}",
        human_bytes(measurement.allocated_bytes.get()),
        private_label(
            measurement.private_allocated_bytes,
            measurement.complete_family_shared_bytes
        ),
        if measurement.partial { ", partial" } else { "" }
    )
}

/// The text lines of the owner operation of a rule.
fn render_owner(out: &mut String, inspection: &OwnerInspection) {
    put_line!(
        out,
        "  Owner operation: {} ({}), layout {} {}",
        inspection.kind.as_str(),
        label(&inspection.bound),
        inspection.layout.layout,
        label(&inspection.layout.lifecycle)
    );
    let root: String = inspection.scope.path.as_ref().map_or_else(
        || "(not resolved)".to_owned(),
        |path| path.display().to_string(),
    );
    put_line!(
        out,
        "  Scope root: {root}   {}",
        label(&inspection.scope.outcome)
    );
    match &inspection.measured {
        Some(measured) => put_line!(
            out,
            "  Measured: {} allocated, {} entries{}{}",
            human_bytes(measured.allocated_bytes.get()),
            measured.entries.get(),
            if measured.complete {
                ""
            } else {
                ", not complete"
            },
            if inspection.whole_cache {
                "; the size is of the whole cache, and the producer removes only a part of it"
            } else {
                ""
            }
        ),
        None => out.push_str("  Measured: no measurement\n"),
    }
    match (&inspection.program.executable, inspection.program.problem) {
        (Some(executable), _) => {
            put_line!(out, "  Executable: {}", executable.display_label());
            if let Some(interpreter) = &inspection.program.interpreter {
                put_line!(
                    out,
                    "  Interpreter: {} {}",
                    interpreter.display_label(),
                    inspection.program.interpreter_arguments.join(" ")
                );
            }
        }
        (None, problem) => put_line!(
            out,
            "  Executable: none ({})",
            problem.unwrap_or("executable_not_found")
        ),
    }
    put_line!(out, "  Command: {}", inspection.arguments.join(" "));
    for entry in &inspection.environment {
        put_line!(out, "  Env: {}={}", entry.name, entry.value);
    }
    put_line!(out, "  Guard: {}", label(&inspection.guard));
    put_line!(out, "  Effect: {}", inspection.effect);
    put_line!(out, "  Consequence: {}", inspection.regeneration);
    put_line!(out, "  Bound: {}", inspection.bound_reason);
    put_line!(out, "  Root lookup: {}", inspection.lookup);
    if inspection.needs_include_clear {
        out.push_str("  A plan of this rule needs `--include-clear`.\n");
    }
}

/// The short label of a serialized value: its text, or the text of its
/// `kind` field with its `reason` field.
/// The text of a fact of a worktree: its value, or why it is not known.
fn evidence_label<T: Serialize>(evidence: &Evidence<T>) -> String {
    match evidence {
        Evidence::Known(value) => label(value),
        Evidence::Unknown(reason) => format!("unknown ({reason})"),
    }
}

fn label<T: Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(text)) => text,
        Ok(serde_json::Value::Object(map)) => {
            let kind: &str = map
                .get("kind")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            match map.get("reason").and_then(serde_json::Value::as_str) {
                Some(reason) => format!("{kind}: {reason}"),
                None => kind.to_owned(),
            }
        }
        _ => String::new(),
    }
}

/// Refuses `--root`, `--no-mise`, and `--allow-unmarked` for a rule that
/// does not search projects.
fn no_project_roots(arguments: &CleanInspectArgs) -> Result<(), ErrorBody> {
    if !arguments.projects.roots.is_empty()
        || arguments.projects.no_mise
        || arguments.allow_unmarked
        || arguments.unexplained
    {
        return Err(option_not_accepted());
    }
    Ok(())
}

impl InspectView {
    /// The view of the inspection of a clear rule.
    fn set_clear(&mut self, clear: ClearInspectView) {
        self.kind = "clear";
        self.note = if clear.inspection_only {
            INSPECTION_ONLY_NOTE
        } else {
            CLEAR_NOTE
        };
        self.clear = Some(clear);
    }
}

/// The configuration of the command: the proposal of the user, or the
/// built-in template when the default file does not exist.
pub(super) fn proposal_config(environment: &Environment) -> Result<ValidatedConfig, ErrorBody> {
    let proposal: Proposal = config::load(environment, &ProposalOption { config: None }, true)?;
    config::validated(&proposal)
}

/// The inputs of one inspection.
struct InspectContext<'a> {
    environment: &'a Environment,
    registry: &'a ReviewedRules,
    config: &'a ValidatedConfig,
    locations: &'a ProtectedLocations,
    host: &'a DiscoveryHost,
    evidence: &'a SharedEnvironment,
    cancel: &'a CancellationToken,
}

impl InspectContext<'_> {
    /// The inspection of `project.dependency-directory` and the read of
    /// mise.
    fn projects(
        &self,
        arguments: &ProjectRootArgs,
        allow_unmarked: bool,
    ) -> Result<(ProjectInspection, MiseDiscovery), ErrorBody> {
        let roots: ProjectRoots = project_roots(
            self.environment,
            self.config,
            arguments,
            self.locations,
            true,
        )?;
        if roots.roots.is_empty() {
            return Err(no_search_roots());
        }
        let inspection: ProjectInspection = cleanup::inspect_projects(
            self.registry,
            self.host,
            self.config,
            &roots.roots,
            allow_unmarked,
            self.evidence.as_ref(),
            self.cancel,
        );
        Ok((inspection, roots.mise))
    }

    /// The inspection of the clear rule `rule`: the discovery of its roots,
    /// whatever its lifecycle state, with no consent and no plan.
    /// The inventory of the local model stores.
    fn models(&self) -> ModelStoreInspection {
        cleanup::inspect_models(
            self.registry,
            self.host,
            self.evidence.as_ref(),
            self.cancel,
        )
    }

    fn clear(&self, rule: &str) -> Result<ClearInspectView, ErrorBody> {
        let found = self.registry.clear_rule(rule).zip(cleanup::inspect_clear(
            self.registry,
            rule,
            self.host,
            self.evidence.as_ref(),
            self.cancel,
        ));
        let Some((clear, (discovery, roots))) = found else {
            return Err(rule_error(
                "inspection_not_available",
                "this build has no inspection for this clear rule; the command made no change",
            ));
        };
        Ok(ClearInspectView::new(clear, &discovery, roots))
    }

    /// The inspection of `git.linked-worktree`. The rule has search roots
    /// only: a project root of mise is not walked for it, and it takes no
    /// `--allow-unmarked`.
    fn worktrees(&self, arguments: &CleanInspectArgs) -> Result<WorktreeInspection, ErrorBody> {
        if arguments.allow_unmarked {
            return Err(option_not_accepted());
        }
        let roots: ProjectRoots = project_roots(
            self.environment,
            self.config,
            &arguments.projects,
            self.locations,
            false,
        )?;
        // The worktree folders of coding tools that exist are search roots
        // also, unless the configuration turns the catalog off.
        let roots = cleanup::worktree_roots(self.config, self.host, &roots.roots);
        if roots.is_empty() {
            return Err(no_search_roots());
        }
        Ok(cleanup::inspect_worktrees(
            self.registry,
            self.config,
            self.host,
            &roots,
            self.cancel,
        ))
    }
}

impl InspectView {
    /// The view of `rule` with no inspection yet.
    fn new(rule: &str) -> Self {
        Self {
            rule: rule.to_owned(),
            kind: "project",
            mise: None,
            projects: None,
            cache: None,
            worktrees: None,
            clear: None,
            discovery: None,
            models: None,
            owner: None,
            application_caches: None,
            unexplained: None,
            environment_note: None,
            paseo_agents: None,
            note: NOTE,
        }
    }
}

/// The inspection of `application.cache-inventory`.
fn application_caches(context: &InspectContext<'_>, principal: Uid) -> AppCacheInspection {
    context.registry.app_caches().inspect(
        AppCacheHost {
            principal,
            locations: context.locations,
            user_exclusions: &context.host.user_exclusions,
            full_disk_access: context.host.full_disk_access,
        },
        &cleanup::summary::installed_identifiers(
            context.environment.home.as_deref(),
            context.host.full_disk_access,
            context.cancel,
        ),
        MeasureLimits::default(),
        context.cancel,
        &WallScanClock,
    )
}

/// The text of `application.cache-inventory`.
fn render_application_caches(out: &mut String, inspection: &AppCacheInspection) {
    for root in &inspection.roots {
        let path: String = root.path.as_ref().map_or_else(
            || "(home unknown)".to_owned(),
            |path| path.display().to_string(),
        );
        let outcome: &str = match root.outcome {
            AppCacheRootOutcome::Examined => "examined",
            AppCacheRootOutcome::Absent => "absent",
            AppCacheRootOutcome::Refused(reason) => reason,
        };
        let guarded: &str = if root.needs_full_disk_access {
            "   (needs Full Disk Access)"
        } else {
            ""
        };
        put_line!(out, "  Root: {path}   {outcome}{guarded}");
        for unit in &root.units {
            let size: String = match &unit.outcome {
                AppCacheUnitOutcome::Measured { size } => size_label(size),
                AppCacheUnitOutcome::SymbolicLink => "symbolic link, not followed".to_owned(),
                AppCacheUnitOutcome::ExcludedPath => "excluded_path".to_owned(),
                AppCacheUnitOutcome::Protected => "protected".to_owned(),
            };
            let owner: String = match &unit.owner {
                OwnerEvidence::InstalledApplication { application, .. } => {
                    format!("installed application {}", application.display())
                }
                OwnerEvidence::IdentifierInName { identifier } => {
                    format!("identifier in name {identifier}, no installed application")
                }
                OwnerEvidence::NoOwnerFound => "no owner found".to_owned(),
            };
            put_line!(out, "    Unit: {}   {size}   {owner}", unit.path.display());
            if let Some(family) = unit.family {
                put_line!(
                    out,
                    "      {} ({}): {}",
                    family.display_name,
                    family.kind,
                    family.consequence
                );
            }
        }
        if root.units_omitted > 0 {
            put_line!(out, "    Units not listed: {}", root.units_omitted);
        }
    }
    put_line!(out, "  {}", inspection.note);
}

/// The text of the unexplained directories.
fn render_unexplained(out: &mut String, report: &UnexplainedReport) {
    put_line!(
        out,
        "  Ignored directories that no layout explains, at least {}: {}{}",
        human_bytes(report.min_size.get()),
        report.directories.len() + report.directories_omitted,
        if report.complete {
            ""
        } else {
            "   (the report is not complete)"
        }
    );
    for found in &report.directories {
        let markers: String = if found.markers.is_empty() {
            "no marker".to_owned()
        } else {
            found.markers.join(", ")
        };
        put_line!(
            out,
            "    {}   {}{}   {markers}",
            found.path.display(),
            human_bytes(found.allocated_bytes.get()),
            if found.complete { "" } else { " (at least)" }
        );
    }
    for failure in &report.failures {
        put_line!(
            out,
            "    Not listed: {}   {}",
            failure.work_tree.display(),
            failure.reason
        );
    }
}

/// The text of a bounded size.
fn size_label(size: &SizeReading) -> String {
    match size {
        SizeReading::Measured {
            allocated_bytes,
            coverage,
            ..
        } => {
            let partial: &str = if matches!(coverage, svalnir_core::observation::Coverage::Complete)
            {
                ""
            } else {
                ", partial (a lower bound)"
            };
            format!("{} allocated{partial}", human_bytes(allocated_bytes.get()))
        }
        SizeReading::Unavailable { cause } => format!("size unavailable: {}", cause.as_str()),
    }
}

fn rule_error(code: &'static str, message: &'static str) -> ErrorBody {
    ErrorBody::new(code, ErrorFamily::Request, ErrorStage::Arguments, message)
        .with_fields(&["rule"])
}

/// The error of a rule that `clean inspect` does not inspect: a rule of
/// the registry with no inspection, or a rule that the registry does not
/// have.
fn rule_not_inspected(registry: &ReviewedRules, rule: &str) -> ErrorBody {
    if registry
        .rules()
        .iter()
        .any(|known| known.reference.id.as_str() == rule)
    {
        rule_error(
            "inspection_not_available",
            "this build has no `clean inspect` for this rule: it inspects `project.dependency-directory`, `git.linked-worktree`, the six cache rules, each rule with an owner operation, the clear rules, `models.store-inventory`, and `application.cache-inventory`; the command made no change",
        )
    } else {
        rule_error(
            "unknown_rule",
            "the rule registry of this build has no rule with this ID; the command made no change",
        )
    }
}

#[derive(Serialize)]
struct SuggestRootsView {
    roots: Vec<SuggestedRoot>,
}

impl SuggestRootsView {
    fn render(&self) -> String {
        let mut out: String = String::new();
        if self.roots.is_empty() {
            put_line!(
                out,
                "No usual project folder of the home directory holds a project marker."
            );
            return out;
        }
        put_line!(
            out,
            "Suggested search roots (add with --root or [cleanup.projects].search_roots):"
        );
        for root in &self.roots {
            let bound: &str = if root.complete { "" } else { ", lower bound" };
            let noun: &str = if root.marked_directories == 1 {
                "directory"
            } else {
                "directories"
            };
            put_line!(
                out,
                "  ~/{}  {} marked {noun}{bound}",
                root.relative,
                root.marked_directories
            );
        }
        out
    }
}

#[derive(Debug, Serialize)]
struct ProjectsRowsView {
    #[serde(flatten)]
    view: ProjectsView,
    note: &'static str,
}

const PROJECTS_NOTE: &str = "One row for each project directory with a generated directory, and for each repository with linked worktrees, in the search roots. The unit total is the allocated size of the measured units; the activity is the busiest state of the units of the project. The view changes nothing.";

impl ProjectsRowsView {
    fn render(&self) -> String {
        let mut out: String = String::new();
        put_line!(out, "Projects: {}", self.view.projects.len());
        for row in &self.view.projects {
            let activity: &str = match row.activity {
                Some(RecencyState::Quiet) => "quiet",
                Some(RecencyState::Active) => "active",
                Some(RecencyState::Busy) => "busy",
                None => "not known",
            };
            put_line!(
                out,
                "  {}   {} units, {}   {activity}",
                row.project.display(),
                row.units,
                human_bytes(row.unit_bytes)
            );
            if let Some(repository) = &row.repository {
                put_line!(out, "    repository: {}", repository.display());
            }
            for checkout in &row.checkouts {
                put_line!(
                    out,
                    "    checkout: {}   {}   {}   landed: {}",
                    checkout.path.as_ref().map_or_else(
                        || "(no directory)".to_owned(),
                        |path| path.display().to_string()
                    ),
                    checkout.branch.as_deref().unwrap_or("(detached)"),
                    match checkout.verdict {
                        WorktreeVerdict::HasWork => "has_work",
                        WorktreeVerdict::NotKnown => "not_known",
                        WorktreeVerdict::NoWorkSeen => "no_work_seen",
                    },
                    match checkout.landed {
                        Some(Landed::Yes) => "yes",
                        Some(Landed::No) => "no",
                        None => "not known",
                    }
                );
            }
        }
        if self.view.truncated {
            put_line!(out, "More projects exist than the view lists.");
        }
        put_line!(out, "Note: {}", self.note);
        out
    }
}

fn projects_view(
    arguments: &CleanInspectArgs,
    registry: &ReviewedRules,
    config: &ValidatedConfig,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    if arguments.unexplained {
        return Err(option_not_accepted().into());
    }
    let environment: &Environment = invocation.environment;
    let locations: ProtectedLocations = ProtectedLocations::resolve(
        environment.home.as_deref(),
        environment.state_directory().ok().as_deref(),
    );
    let mut host: DiscoveryHost =
        DiscoveryHost::automatic(session::current_uid(), locations.clone(), config);
    host.full_disk_access = environment.seams.full_disk_access();
    let cancel: CancellationToken = CancellationToken::new();
    let evidence: SharedEnvironment = environment.seams.discovery_environment();
    let context: InspectContext<'_> = InspectContext {
        environment,
        registry,
        config,
        locations: &locations,
        host: &host,
        evidence: &evidence,
        cancel: &cancel,
    };
    let (projects, _) = context.projects(&arguments.projects, arguments.allow_unmarked)?;
    let worktrees: WorktreeInspection = context.worktrees(arguments)?;
    let view = ProjectsRowsView {
        view: svalnir_agent::rules::projects_view::projects_view(&projects, &worktrees),
        note: PROJECTS_NOTE,
    };
    invocation.emit(Kind::Report, &view, ProjectsRowsView::render)?;
    Ok(ExitStatus::Success)
}

fn suggest_roots_report(
    arguments: &CleanInspectArgs,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    no_project_roots(arguments)?;
    let environment: &Environment = invocation.environment;
    let home: &Path = environment.home.as_deref().ok_or_else(home_unknown)?;
    let view = SuggestRootsView {
        roots: suggest_roots(home, session::current_uid()),
    };
    invocation.emit(Kind::Report, &view, SuggestRootsView::render)?;
    Ok(ExitStatus::Success)
}

fn inspect_without_rule(
    arguments: &CleanInspectArgs,
    registry: ReviewedRules,
    config: ValidatedConfig,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    if arguments.projects_view {
        return projects_view(arguments, &registry, &config, invocation);
    }
    no_project_roots(arguments)?;
    super::summary::inspect_all(registry, config, invocation)
}

fn inspect_rule(
    context: &InspectContext<'_>,
    arguments: &CleanInspectArgs,
    rule: &str,
    principal: Uid,
) -> Result<InspectView, ErrorBody> {
    let InspectContext {
        environment,
        registry,
        config,
        locations,
        host,
        evidence,
        cancel,
    } = *context;
    let mut view: InspectView = InspectView::new(rule);
    let owner_host: InspectionHost<'_> = InspectionHost {
        principal,
        locations,
        user_exclusions: &host.user_exclusions,
        cache_locations: &host.cache_locations,
        full_disk_access: host.full_disk_access,
    };
    let owner: Option<OwnerInspection> = registry.producer(rule).map(|producer| {
        producer.inspect(
            &owner_host,
            MAX_PRODUCER_EXECUTABLE_BYTES,
            cancel,
            evidence.as_ref(),
        )
    });
    if rule == PROJECT_RULE_ID {
        let (inspection, mise) = context.projects(&arguments.projects, arguments.allow_unmarked)?;
        if arguments.unexplained {
            let git = svalnir_agent::rules::git::GitTool::locate();
            view.unexplained = Some(unexplained::unexplained(
                &unexplained::UnexplainedRequest {
                    inspection: &inspection,
                    git: git.as_ref().map_err(|problem| *problem),
                    principal,
                    min_size: arguments.min_size.unwrap_or(unexplained::DEFAULT_MIN_SIZE),
                },
                cancel,
            ));
        }
        view.projects = Some(inspection);
        view.mise = Some(mise);
        view.paseo_agents = paseo_hint(config, environment.home.as_deref());
    } else if rule == WORKTREE_RULE_ID {
        if arguments.unexplained {
            return Err(option_not_accepted());
        }
        view.kind = "worktree";
        view.worktrees = Some(context.worktrees(arguments)?);
    } else if let Some(cache) = registry.cache(rule) {
        no_project_roots(arguments)?;
        view.kind = "cache";
        view.cache = Some(cache.inspect(
            owner_host,
            InspectionLimits::default(),
            cancel,
            evidence.as_ref(),
        ));
        view.owner = owner;
    } else if let Some(owner) = owner {
        no_project_roots(arguments)?;
        view.kind = "owner";
        view.owner = Some(owner);
    } else if matches!(
        rule,
        svalnir_agent::rules::XCODE_DERIVED_DATA_RULE_ID
            | svalnir_agent::rules::EXPIRED_TEMPORARY_RULE_ID
    ) {
        no_project_roots(arguments)?;
        let inspect = if rule == svalnir_agent::rules::XCODE_DERIVED_DATA_RULE_ID {
            cleanup::summary::inspect_xcode
        } else {
            cleanup::summary::inspect_temporary
        };
        view.kind = "discovery";
        view.discovery = Some(GeneratedView::of(inspect(
            registry,
            host,
            evidence.as_ref(),
            cancel,
        )));
        view.note = "Inspection only. These estimates do not grant permission to remove data.";
    } else if registry.clear_rule(rule).is_some() {
        no_project_roots(arguments)?;
        view.set_clear(context.clear(rule)?);
    } else if rule == MODEL_STORE_RULE_ID {
        no_project_roots(arguments)?;
        view.kind = "models";
        view.models = Some(context.models());
    } else if rule == APP_CACHE_RULE_ID {
        no_project_roots(arguments)?;
        view.kind = "application_caches";
        view.application_caches = Some(application_caches(context, principal));
    } else {
        return Err(rule_not_inspected(registry, rule));
    }
    Ok(view)
}

pub(crate) fn inspect(
    arguments: &CleanInspectArgs,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    let environment: &Environment = invocation.environment;
    if arguments.suggest_roots {
        return suggest_roots_report(arguments, invocation);
    }
    let registry: ReviewedRules = environment
        .seams
        .rule_registry()
        .map_err(|_| super::evict::registry_unavailable())?;
    let config: ValidatedConfig = proposal_config(environment)?;
    let Some(rule) = arguments.rule.as_deref() else {
        return inspect_without_rule(arguments, registry, config, invocation);
    };
    let locations: ProtectedLocations = ProtectedLocations::resolve(
        environment.home.as_deref(),
        environment.state_directory().ok().as_deref(),
    );
    let principal: Uid = session::current_uid();
    let mut host: DiscoveryHost = DiscoveryHost::automatic(principal, locations.clone(), &config);
    host.full_disk_access = environment.seams.full_disk_access();
    let cancel: CancellationToken = CancellationToken::new();
    let evidence: SharedEnvironment = environment.seams.discovery_environment();
    let context: InspectContext<'_> = InspectContext {
        environment,
        registry: &registry,
        config: &config,
        locations: &locations,
        host: &host,
        evidence: &evidence,
        cancel: &cancel,
    };
    let mut view = inspect_rule(&context, arguments, rule, principal)?;
    view.environment_note = variable_note(rule, &environment.cache_variables);
    invocation.emit(Kind::Report, &view, InspectView::render)?;
    Ok(ExitStatus::Success)
}

/// `clean explain PATH`: the inspection of each rule with the configuration
/// proposal, then the explanation of the path.
pub(crate) fn explain(
    arguments: &crate::cli::CleanExplainArgs,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    let environment: &Environment = invocation.environment;
    let registry: ReviewedRules = environment.seams.rule_registry().map_err(|_| {
        ErrorBody::new(
            "rule_registry_unavailable",
            ErrorFamily::Native,
            ErrorStage::Dispatch,
            "the rule registry of this build is not usable; the command made no change",
        )
    })?;
    let config: ValidatedConfig = proposal_config(environment)?;
    super::explain::explain_path(arguments, registry, config, invocation)
}
