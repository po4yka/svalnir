//! The live path of the cleanup rules: the view of the inspection of each
//! rule and of the sealed plan of one rule.
//!
//! The rule checks, the discoveries, the inspections, and the plan builder
//! calls are the shared ones of `svalnir_agent::client::cleanup`, which
//! `svalnir clean inspect` and `svalnir clean plan --mode evict|owner` also
//! call; this module only turns their results into the rows of the window.
//!
//! The inspection is read-only. The plan is made in this process and is
//! not recorded: the window records it and writes its apply request to the
//! queue only after the confirmation ([`super::live::LivePort`]). The
//! model calls these functions on a background thread only.

use super::{
    ActionState, Unavailable,
    cleanup::{
        CleanupProposal, CleanupRequest, CleanupSnapshot, CleanupTarget, OwnerFacts, PlanKind,
        RootRow, RuleFamily, RuleInspection, SizeKind, TARGET_LIMIT, TRASH_STATEMENT, TrashSource,
        UNIT_LIMIT, UnitFacts, UnitRow, WorktreeMark, WorktreeSelection, exclusion_path,
        repository_warning, worktree_confirmation, worktree_plan_path,
    },
};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::Arc,
    time::SystemTime,
};
use svalnir_agent::rules::projects_view::projects_view;
use svalnir_agent::{
    client::cleanup::{
        self, EvictDiscovery, ManualPlanError, ManualPlanInputs, MiseRequest, ProjectRoots,
        RuleSelectionError, trash,
    },
    platform::process::DarwinProcessSource,
    protection::ProtectedLocations,
    rules::{
        DiscoveryHost, EvictionCandidate, EvictionDiscovery, ReviewedRules, RootResult,
        SharedEnvironment, SizeMeasure, SourceEnvironment, UnitMeasurement, XCODE_ORPHAN_LAYOUT,
        caches::{
            CacheInspection, CacheMeasurement, InspectionLimits, ReclaimFigure, RootOutcome,
            UnitOutcome,
        },
        clear::{ClearRootEntry, ClearRule, RootSource as ClearRootSource},
        producers::{
            GuardOutcome, MAX_PRODUCER_EXECUTABLE_BYTES, OWNER_SCOPE_UNMARKED, OwnerInspection,
            ProducerBindError, ProducerBinding, ProducerRule, guard_code,
        },
        projects::{PROJECT_RULE_ID, ProjectUnitOutcome, SearchRootOutcome, SearchRootReport},
    },
    scan::{CancellationToken, ScanResult, WallScanClock},
    store::Store,
};
use svalnir_core::{
    action::{ClientRole, Plan},
    config::ValidatedConfig,
    file::LosslessPath,
    id::{PlanId, PolicyRevisionId, ScanId},
    plan::{
        CleanupEntry, PlanBuildError, PlanExplanation, PlanOutcome, TargetExplanation, explain,
    },
    policy::EvaluationClock,
    process::Uid,
    quantity::Bytes,
    rule::{LifecycleState, Rule},
    time::WallTime,
};

/// The text of the configuration template: a document with no key other
/// than the schema version, so each value comes from the template.
const TEMPLATE_DOCUMENT: &str = "schema_version = 1\n";

/// The home directory and the process evidence of the inspections and the
/// plans of this window. A test gives a temporary home directory and a
/// fixture environment.
#[derive(Clone)]
pub(super) struct LiveEnvironment {
    /// The home directory of the user.
    pub(super) home: Option<PathBuf>,
    /// The clock and the process evidence of a discovery.
    pub(super) evidence: SharedEnvironment,
}

impl std::fmt::Debug for LiveEnvironment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveEnvironment")
            .field("home", &self.home)
            .finish_non_exhaustive()
    }
}

impl LiveEnvironment {
    /// `HOME` and the process table of the host.
    pub(super) fn host() -> Self {
        Self {
            home: std::env::var_os("HOME").map(PathBuf::from),
            evidence: Arc::new(SourceEnvironment(DarwinProcessSource::new())),
        }
    }
}

/// The inputs that each inspection and each plan read.
struct Host {
    config: ValidatedConfig,
    locations: ProtectedLocations,
    principal: Uid,
    evidence: SharedEnvironment,
}

impl Host {
    fn new(
        config: ValidatedConfig,
        state_directory: Option<&Path>,
        environment: &LiveEnvironment,
    ) -> Self {
        Self {
            config,
            locations: ProtectedLocations::resolve(environment.home.as_deref(), state_directory),
            principal: svalnir_agent::observe::current_uid(),
            evidence: Arc::clone(&environment.evidence),
        }
    }

    /// The host of an inspection, as `clean inspect` makes it.
    fn inspection(&self) -> DiscoveryHost {
        DiscoveryHost::automatic(self.principal, self.locations.clone(), &self.config)
    }

    /// The host of a manual plan, as `clean plan` makes it.
    fn manual(&self) -> DiscoveryHost {
        DiscoveryHost::manual(self.principal, self.locations.clone(), &self.config)
    }

    /// The roots of a rule that searches projects: the configuration and,
    /// with `with_mise`, the project roots that mise records.
    fn project_roots(&self, with_mise: bool) -> Result<ProjectRoots, &'static str> {
        let home: &Path = self
            .locations
            .home_directory()
            .ok_or("home_directory_unavailable")?;
        let state_home = std::env::var_os("XDG_STATE_HOME");
        let config_home = std::env::var_os("XDG_CONFIG_HOME");
        let roots: ProjectRoots = cleanup::project_roots(
            &self.config,
            home,
            Vec::new(),
            MiseRequest {
                read: with_mise,
                state_home: state_home.as_deref(),
                config_home: config_home.as_deref(),
            },
            self.principal,
        )
        .map_err(|_| "too_many_search_roots")?;
        if roots.roots.is_empty() {
            return Err("no_search_roots");
        }
        Ok(roots)
    }
}

/// The configuration of an inspection: the revision in effect, when the
/// journal has one, else the built-in template. `None` when neither gives a
/// valid configuration.
fn inspection_config(state_directory: Option<&Path>) -> Option<ValidatedConfig> {
    let from_journal: Option<ValidatedConfig> = state_directory.and_then(|directory| {
        let path: PathBuf = svalnir_agent::runtime::journal_path(directory);
        let journal = svalnir_agent::observe::open_existing_journal_read_only(&path).ok()??;
        let stored =
            svalnir_agent::observe::read_authority(&journal, svalnir_agent::observe::current_uid())
                .ok()?;
        svalnir_agent::client::active_config(&journal, &stored.state)
            .ok()
            .map(|active| active.config)
    });
    from_journal.or_else(|| {
        svalnir_core::config::parse_and_validate(TEMPLATE_DOCUMENT)
            .result
            .ok()
    })
}

const fn lifecycle_name(state: &LifecycleState) -> &'static str {
    match state {
        LifecycleState::Proposed => "proposed",
        LifecycleState::InspectionValidated { .. } => "inspection_validated",
        LifecycleState::ManualActionValidated { .. } => "manual_action_validated",
        LifecycleState::AutomaticEvictionValidated { .. } => "automatic_eviction_validated",
        LifecycleState::Disabled { .. } => "disabled",
        LifecycleState::Retired => "retired",
        LifecycleState::Unrecognized => "unrecognized",
    }
}

/// The lifecycle state of the layouts of `rule`, as one text: the state of
/// each layout when they differ.
fn lifecycle_text(rule: &Rule) -> String {
    let mut states: Vec<&'static str> = rule
        .layouts
        .iter()
        .map(|layout| lifecycle_name(&layout.lifecycle))
        .collect();
    states.dedup();
    if states.is_empty() {
        "proposed".to_owned()
    } else {
        states.join(", ")
    }
}

fn path_text(path: Option<&Path>) -> String {
    path.map_or_else(
        || "(not resolved)".to_owned(),
        |path| path.display().to_string(),
    )
}

fn cache_unit(path: &Path, measurement: &CacheMeasurement) -> UnitRow {
    let (size, size_kind): (u64, SizeKind) = match measurement.reclaim {
        ReclaimFigure::PrivateAllocated { bytes } => (bytes.get(), SizeKind::PrivateAllocated),
        ReclaimFigure::AllocatedUpperBound { .. } => (
            measurement.allocated_bytes.get(),
            SizeKind::AllocatedUpperBound,
        ),
        ReclaimFigure::NotKnownLinkedIntoProjects | ReclaimFigure::NotKnownClonedStorage => (
            measurement.allocated_bytes.get(),
            SizeKind::AllocatedNotReclaim,
        ),
    };
    UnitRow {
        path: path.display().to_string(),
        size: Some(size),
        size_kind,
        partial: measurement.partial,
        reason: None,
        exclude_path: exclusion_path(Some(path)),
        worktree: None,
        facts: UnitFacts::default(),
    }
}

/// The size of a clear unit: its estimate when it is the private allocated
/// bytes, and otherwise its allocated bytes as an upper estimate.
fn clear_size(measurement: &UnitMeasurement) -> (u64, SizeKind) {
    match measurement.estimate.measure {
        SizeMeasure::PrivateAllocatedBytes => {
            (measurement.estimate.bytes.get(), SizeKind::PrivateAllocated)
        }
        SizeMeasure::AllocatedBytes => (
            measurement.allocated_bytes.get(),
            SizeKind::AllocatedUpperBound,
        ),
    }
}

fn refused_unit(path: &Path, reason: &str) -> UnitRow {
    UnitRow {
        path: path.display().to_string(),
        size: None,
        size_kind: SizeKind::AllocatedUpperBound,
        partial: false,
        reason: Some(reason.to_owned()),
        exclude_path: exclusion_path(Some(path)),
        worktree: None,
        facts: UnitFacts::default(),
    }
}

fn root_outcome(outcome: RootOutcome) -> String {
    match outcome {
        RootOutcome::Examined => "examined".to_owned(),
        RootOutcome::Absent => "absent".to_owned(),
        RootOutcome::NoPath => "no path".to_owned(),
        RootOutcome::Refused(reason) => format!("refused: {reason}"),
    }
}

/// An inspection with no unit yet.
fn empty_inspection(
    rule: &Rule,
    family: RuleFamily,
    plan: Option<PlanKind>,
    permits_plan: bool,
) -> RuleInspection {
    RuleInspection {
        rule: rule.reference.id.as_str().to_owned(),
        revision: rule.reference.revision.as_str().to_owned(),
        family,
        producer: rule.owner.producer.clone(),
        lifecycle: lifecycle_text(rule),
        layouts: rule
            .layouts
            .iter()
            .map(|layout| {
                (
                    layout.layout.clone(),
                    lifecycle_name(&layout.lifecycle).to_owned(),
                )
            })
            .collect(),
        plan,
        permits_plan,
        needs_clear: false,
        project_options: false,
        roots: Vec::new(),
        units: Vec::new(),
        units_omitted: 0,
        owner: None,
        notes: Vec::new(),
        problem: None,
    }
}

fn push_unit(inspection: &mut RuleInspection, unit: UnitRow) {
    if inspection.units.len() < UNIT_LIMIT {
        inspection.units.push(unit);
    } else {
        inspection.units_omitted = inspection.units_omitted.saturating_add(1);
    }
}

fn add_cache(inspection: &mut RuleInspection, cache: &CacheInspection) {
    for root in &cache.roots {
        inspection.roots.push(RootRow {
            path: path_text(root.path.as_deref()),
            state: root_outcome(root.outcome),
        });
        for unit in &root.units {
            let row: UnitRow = match &unit.outcome {
                UnitOutcome::Measured(measurement) => cache_unit(&unit.path, measurement),
                UnitOutcome::Absent => continue,
                UnitOutcome::UnsupportedLayout => refused_unit(&unit.path, "unsupported_layout"),
                UnitOutcome::Refused { reason } => refused_unit(&unit.path, reason),
            };
            push_unit(inspection, row);
        }
    }
}

/// The owner facts of an inspection.
fn owner_facts(owner: &OwnerInspection) -> OwnerFacts {
    let executable: String = owner.program.executable.as_ref().map_or_else(
        || {
            format!(
                "(no executable: {})",
                owner.program.problem.unwrap_or("executable_not_found")
            )
        },
        LosslessPath::display_label,
    );
    let mut command: Vec<String> = Vec::new();
    if let Some(interpreter) = &owner.program.interpreter {
        command.push(interpreter.display_label());
        command.extend(owner.program.interpreter_arguments.iter().cloned());
    }
    command.push(executable);
    command.extend(owner.arguments.iter().cloned());
    OwnerFacts {
        kind: owner.kind.as_str().to_owned(),
        command: command.join(" "),
        environment: owner
            .environment
            .iter()
            .map(|entry| format!("{}={}", entry.name, entry.value))
            .collect(),
        effect: owner.effect.to_owned(),
        consequence: owner.regeneration.to_owned(),
        scope: path_text(owner.scope.path.as_deref()),
    }
}

fn add_owner(inspection: &mut RuleInspection, owner: &OwnerInspection) {
    inspection.needs_clear = owner.needs_include_clear;
    inspection.owner = Some(owner_facts(owner));
    if inspection.roots.is_empty() {
        inspection.roots.push(RootRow {
            path: path_text(owner.scope.path.as_deref()),
            state: root_outcome(owner.scope.outcome),
        });
    }
    if let Some(measured) = &owner.measured
        && inspection.units.is_empty()
    {
        let (size, kind): (u64, SizeKind) =
            match (owner.whole_cache, measured.private_allocated_bytes) {
                (true, _) => (measured.allocated_bytes.get(), SizeKind::WholeCache),
                (false, Some(private)) => (private.get(), SizeKind::PrivateAllocated),
                (false, None) => (
                    measured.allocated_bytes.get(),
                    SizeKind::AllocatedUpperBound,
                ),
            };
        push_unit(
            inspection,
            UnitRow {
                path: path_text(owner.scope.path.as_deref()),
                size: Some(size),
                size_kind: kind,
                partial: !measured.complete,
                reason: None,
                exclude_path: exclusion_path(owner.scope.path.as_deref()),
                worktree: None,
                facts: UnitFacts::default(),
            },
        );
    }
    if let GuardOutcome::Refused { reason, .. } = &owner.guard {
        inspection.problem = Some(format!(
            "The guard of the rule refuses the command now ({reason})."
        ));
    }
}

fn search_root_rows(reports: &[SearchRootReport]) -> Vec<RootRow> {
    reports
        .iter()
        .map(|report| RootRow {
            path: report.path.as_ref().map_or_else(
                || report.relative.display().to_string(),
                |path| path.display().to_string(),
            ),
            state: match &report.outcome {
                SearchRootOutcome::Examined(_) => "examined".to_owned(),
                SearchRootOutcome::Absent => "absent".to_owned(),
                SearchRootOutcome::Refused(reason) => format!("refused: {reason}"),
                SearchRootOutcome::Covered(reason) => format!("left out: {reason}"),
            },
        })
        .collect()
}

fn blocker_names(candidate: &EvictionCandidate) -> Option<String> {
    let reasons: Vec<String> = candidate
        .discovered
        .blockers
        .iter()
        .map(|reason| cleanup::skip_reason_name(*reason))
        .collect();
    (!reasons.is_empty()).then(|| reasons.join(", "))
}

fn inspect_projects(
    host: &Host,
    registry: &ReviewedRules,
    cancel: &CancellationToken,
    inspection: &mut RuleInspection,
) -> Option<svalnir_agent::rules::projects::ProjectInspection> {
    let roots: ProjectRoots = match host.project_roots(true) {
        Ok(roots) => roots,
        Err(code) => {
            inspection.problem = Some(format!("{} ({code}).", super::reason_of(code)));
            return None;
        }
    };
    let result = cleanup::inspect_projects(
        registry,
        &host.inspection(),
        &host.config,
        &roots.roots,
        false,
        host.evidence.as_ref(),
        cancel,
    );
    inspection.roots = search_root_rows(&result.roots);
    for unit in &result.units {
        let row: UnitRow = match &unit.outcome {
            ProjectUnitOutcome::Measured(measurement) => cache_unit(&unit.path, measurement),
            ProjectUnitOutcome::Refused { reason } => refused_unit(&unit.path, reason),
            ProjectUnitOutcome::RepositoryRefused(refusal) => {
                refused_unit(&unit.path, refusal.reason.as_str())
            }
            ProjectUnitOutcome::Checked => continue,
        };
        push_unit(inspection, project_facts(registry, unit, row));
    }
    Some(result)
}

/// The facts of a unit of `project.dependency-directory` for the cleanup
/// browser: its layout, its project, the newest activity of the project,
/// and the class of regret of its project state.
fn project_facts(
    registry: &ReviewedRules,
    unit: &svalnir_agent::rules::projects::ProjectUnitReport,
    mut row: UnitRow,
) -> UnitRow {
    use svalnir_agent::rules::projects::RecencyState;
    use svalnir_core::rule::regret::{ProjectFact, RegretFacts, regret_class};
    let project: ProjectFact = match unit.recency.as_ref().map(|recency| recency.state) {
        Some(RecencyState::Quiet) => ProjectFact::Quiet,
        Some(RecencyState::Active | RecencyState::Busy) => ProjectFact::Active,
        None => ProjectFact::Unknown,
    };
    row.facts = UnitFacts {
        layout: Some(unit.layout.to_owned()),
        project: Some(unit.project.display().to_string()),
        class: Some(regret_class(&RegretFacts {
            regeneration: svalnir_agent::rules::regret::regeneration(registry, PROJECT_RULE_ID),
            project,
        })),
        last_activity: unit
            .recency
            .as_ref()
            .and_then(|recency| recency.last_activity)
            .and_then(|at| {
                let seconds: u64 = u64::try_from(at.unix_seconds()).ok()?;
                std::time::UNIX_EPOCH.checked_add(
                    std::time::Duration::from_secs(seconds)
                        + std::time::Duration::from_nanos(u64::from(at.subsecond_nanoseconds())),
                )
            }),
    };
    row
}

fn inspect_worktrees(
    host: &Host,
    registry: &ReviewedRules,
    cancel: &CancellationToken,
    inspection: &mut RuleInspection,
) -> Option<svalnir_agent::rules::worktrees::WorktreeInspection> {
    let roots: ProjectRoots = match host.project_roots(false) {
        Ok(roots) => roots,
        Err(code) => {
            inspection.problem = Some(format!("{} ({code}).", super::reason_of(code)));
            return None;
        }
    };
    let discovery = host.inspection();
    let roots = cleanup::worktree_roots(&host.config, &discovery, &roots.roots);
    let result = cleanup::inspect_worktrees(registry, &host.config, &discovery, &roots, cancel);
    inspection.roots = search_root_rows(&result.roots);
    for repository in &result.repositories {
        for worktree in &repository.worktrees {
            push_unit(
                inspection,
                UnitRow {
                    path: path_text(worktree.path.as_deref()),
                    size: None,
                    size_kind: SizeKind::AllocatedUpperBound,
                    partial: false,
                    // The reason of a refused repository, else the first
                    // refusal of the removal mark of the worktree.
                    reason: repository
                        .refused
                        .or(worktree.removal_plan.refusal)
                        .map(str::to_owned),
                    exclude_path: exclusion_path(worktree.path.as_deref()),
                    worktree: repository
                        .refused
                        .is_none()
                        .then(|| {
                            worktree_plan_path(
                                worktree.presence
                                    == svalnir_agent::rules::worktrees::WorktreePresence::Present,
                                worktree.path.as_deref(),
                                &worktree.record,
                            )
                        })
                        .flatten()
                        .map(|plan_path| WorktreeMark {
                            available: worktree.removal_plan.available,
                            needs_with_work: worktree.removal_plan.needs_with_work,
                            refusal: worktree.removal_plan.refusal.map(str::to_owned),
                            plan_path,
                        }),
                    facts: UnitFacts::default(),
                },
            );
        }
    }
    Some(result)
}

fn clear_root_row(root: &ClearRootEntry) -> RootRow {
    let source: String = match &root.source {
        ClearRootSource::Default { pattern } => format!("default {pattern}"),
        ClearRootSource::Configuration { file } => format!("configuration {file}"),
        ClearRootSource::Location => "[[cleanup.caches.locations]] of the configuration".to_owned(),
    };
    match (&root.path, root.problem) {
        (Some(path), _) => RootRow {
            path: path.display().to_string(),
            state: format!("from {source}"),
        },
        (None, problem) => RootRow {
            path: "(not resolved)".to_owned(),
            state: format!("from {source}: {}", problem.unwrap_or("root_not_resolved")),
        },
    }
}

fn inspect_clear(
    host: &Host,
    registry: &ReviewedRules,
    clear: &ClearRule,
    cancel: &CancellationToken,
) -> RuleInspection {
    let rule: &Rule = clear.rule();
    // An inspection-only rule (`xcode.archives`) has no plan and no consent.
    let inspection_only: bool = svalnir_agent::rules::clear::is_inspection_only(clear.spec());
    let mut inspection: RuleInspection = empty_inspection(
        rule,
        if inspection_only {
            RuleFamily::Xcode
        } else {
            RuleFamily::Clear
        },
        (!inspection_only).then_some(PlanKind::Evict),
        !inspection_only && cleanup::permits_evict(registry, rule),
    );
    inspection.needs_clear = !inspection_only;
    inspection.notes = if inspection_only {
        vec![
            format!("Kept: {}", clear.spec().kept),
            format!("Why: {}", clear.spec().regeneration),
        ]
    } else {
        vec![
            format!("Kept: {}", clear.spec().kept),
            format!("After a removal: {}", clear.spec().regeneration),
        ]
    };
    let id: &str = rule.reference.id.as_str();
    let Some((discovery, roots)) = cleanup::inspect_clear(
        registry,
        id,
        &host.inspection(),
        host.evidence.as_ref(),
        cancel,
    ) else {
        inspection.problem = Some("This build has no inspection for this clear rule.".to_owned());
        return inspection;
    };
    inspection.roots = roots.iter().map(clear_root_row).collect();
    for candidate in &discovery.candidates {
        let (size, size_kind): (u64, SizeKind) = clear_size(&candidate.discovered.measurement);
        push_unit(
            &mut inspection,
            UnitRow {
                path: candidate.candidate.candidate.path.display_label(),
                size: Some(size),
                size_kind,
                partial: false,
                reason: blocker_names(candidate),
                exclude_path: exclusion_path(Some(
                    &candidate.candidate.candidate.path.to_path_buf(),
                )),
                worktree: None,
                facts: UnitFacts {
                    layout: Some(candidate.candidate.layout.clone()),
                    ..UnitFacts::default()
                },
            },
        );
    }
    if !discovery.complete {
        inspection.problem =
            Some("The discovery stopped at a bound, so the list is not complete.".to_owned());
    }
    inspection
}

fn generated_inspection(
    registry: &ReviewedRules,
    record: cleanup::summary::RuleRecord,
    family: RuleFamily,
) -> RuleInspection {
    use cleanup::summary::ReclaimBasis;
    let mut inspection = empty_inspection(
        &record.rule,
        family,
        Some(PlanKind::Evict),
        cleanup::permits_evict(registry, &record.rule),
    );
    if family == RuleFamily::Xcode {
        inspection.notes.push(format!(
            "The layout {XCODE_ORPHAN_LAYOUT} is for projects that no longer exist. It requires manual approval."
        ));
    }
    if !record.complete {
        inspection.problem = Some("The inspection could not measure all locations.".to_owned());
    }
    inspection.roots = record
        .roots
        .into_iter()
        .map(|root| RootRow {
            path: path_text(root.path.as_deref()),
            state: root.problem.unwrap_or_else(|| "examined".to_owned()),
        })
        .collect();
    for unit in record.units {
        let size_kind = match unit.reclaim.map(|figure| figure.basis) {
            Some(ReclaimBasis::PrivateAllocated) => SizeKind::PrivateAllocated,
            Some(ReclaimBasis::AllocatedUpperBound) => SizeKind::AllocatedUpperBound,
            None => SizeKind::AllocatedNotReclaim,
        };
        push_unit(
            &mut inspection,
            UnitRow {
                path: path_text(Some(&unit.path)),
                size: unit.reclaim.map(|figure| figure.bytes.get()),
                size_kind,
                partial: unit.partial,
                reason: (!unit.refusals.is_empty()).then(|| unit.refusals.join(", ")),
                exclude_path: exclusion_path(Some(&unit.path)),
                worktree: None,
                facts: UnitFacts {
                    layout: unit.layout,
                    ..UnitFacts::default()
                },
            },
        );
    }
    inspection
}

/// The reason of an inspection that `cancel` stopped. Its partial result is
/// not a snapshot.
pub(super) const INSPECTION_CANCELLED: &str = "The inspection was cancelled.";

fn project_inspection(
    host: &Host,
    registry: &ReviewedRules,
    cancel: &CancellationToken,
) -> (
    RuleInspection,
    Option<svalnir_agent::rules::projects::ProjectInspection>,
) {
    // The rules that search the projects of the user.
    let projects: &Rule = registry.projects().rule();
    let mut project: RuleInspection = empty_inspection(
        projects,
        RuleFamily::Project,
        Some(PlanKind::Evict),
        cleanup::permits_evict(registry, projects),
    );
    project.project_options = true;
    let project_report = inspect_projects(host, registry, cancel, &mut project);
    (project, project_report)
}

fn worktree_inspection(
    host: &Host,
    registry: &ReviewedRules,
    cancel: &CancellationToken,
) -> (
    RuleInspection,
    Option<svalnir_agent::rules::worktrees::WorktreeInspection>,
) {
    // The linked Git worktrees.
    let worktrees: &Rule = registry.worktrees().rule();
    // Each worktree that the mark permits has its own plan control; the
    // plan needs the state `manual_action_validated` of the layout.
    let mut worktree: RuleInspection = empty_inspection(
        worktrees,
        RuleFamily::Worktree,
        Some(PlanKind::Worktree),
        worktrees
            .permits(
                svalnir_agent::rules::worktrees::WORKTREE_LAYOUT,
                &svalnir_core::rule::RuleMode::ManualTrash,
            )
            .is_ok(),
    );
    let report = inspect_worktrees(host, registry, cancel, &mut worktree);
    (worktree, report)
}

/// Inspects each rule of `registry`. Read-only. Each inspection of a rule
/// takes `cancel` and stops at its next check; `cancel` is also read between
/// the rules.
///
/// # Errors
///
/// Returns the reason when no configuration is available, and
/// [`INSPECTION_CANCELLED`] when `cancel` is set before the last rule.
pub(super) fn inspect_rules(
    registry: &ReviewedRules,
    state_directory: Option<&Path>,
    environment: &LiveEnvironment,
    cancel: &CancellationToken,
) -> Result<CleanupSnapshot, String> {
    let captured_at = SystemTime::now();
    let config: ValidatedConfig = inspection_config(state_directory)
        .ok_or_else(|| "No valid configuration is available for the inspection.".to_owned())?;
    let host: Host = Host::new(config, state_directory, environment);
    let stopped = || -> Result<(), String> {
        if cancel.is_cancelled() {
            Err(INSPECTION_CANCELLED.to_owned())
        } else {
            Ok(())
        }
    };
    stopped()?;
    let mut rules: Vec<RuleInspection> = Vec::new();
    let (project, project_report) = project_inspection(&host, registry, cancel);
    rules.push(project);
    stopped()?;
    // The package and build caches, with the owner command of a producer.
    for cache in registry.caches() {
        stopped()?;
        let rule: &Rule = cache.rule();
        let producer: Option<&ProducerRule> = registry.producer(rule.reference.id.as_str());
        let (family, plan, permits): (RuleFamily, Option<PlanKind>, bool) = match producer {
            Some(producer) => (
                RuleFamily::Owner,
                Some(PlanKind::Owner),
                cleanup::permits_owner(producer),
            ),
            None => (RuleFamily::Cache, None, false),
        };
        let mut inspection: RuleInspection = empty_inspection(rule, family, plan, permits);
        let inspection_host = host.inspection();
        add_cache(
            &mut inspection,
            &cache.inspect(
                svalnir_agent::rules::caches::InspectionHost {
                    principal: host.principal,
                    locations: &host.locations,
                    user_exclusions: &inspection_host.user_exclusions,
                    cache_locations: &inspection_host.cache_locations,
                    full_disk_access: inspection_host.full_disk_access,
                },
                InspectionLimits::default(),
                cancel,
                host.evidence.as_ref(),
            ),
        );
        if let Some(producer) = producer {
            add_owner(&mut inspection, &owner_inspection(&host, producer, cancel));
        }
        rules.push(inspection);
    }
    // The producers with an owner command that are not a cache rule.
    for producer in registry.producers() {
        stopped()?;
        if registry
            .cache(producer.rule().reference.id.as_str())
            .is_some()
        {
            continue;
        }
        let mut inspection: RuleInspection = empty_inspection(
            producer.rule(),
            RuleFamily::Owner,
            Some(PlanKind::Owner),
            cleanup::permits_owner(producer),
        );
        add_owner(&mut inspection, &owner_inspection(&host, producer, cancel));
        rules.push(inspection);
    }
    // The clear rules: manual only, and each plan needs the consent.
    for clear in registry.clear().all() {
        stopped()?;
        rules.push(inspect_clear(&host, registry, clear, cancel));
    }
    let (worktree, worktree_report) = worktree_inspection(&host, registry, cancel);
    rules.push(worktree);
    stopped()?;
    let discovery = host.inspection();
    let evidence = host.evidence.as_ref();
    rules.push(generated_inspection(
        registry,
        cleanup::summary::inspect_xcode(registry, &discovery, evidence, cancel),
        RuleFamily::Xcode,
    ));
    stopped()?;
    rules.push(generated_inspection(
        registry,
        cleanup::summary::inspect_temporary(registry, &discovery, evidence, cancel),
        RuleFamily::Temporary,
    ));
    stopped()?;
    let mut snapshot = CleanupSnapshot {
        rules,
        captured_at,
        projects: project_report
            .zip(worktree_report)
            .map(|(projects, worktrees)| projects_view(&projects, &worktrees)),
    };
    super::cleanup::assign_classes(&mut snapshot, registry);
    Ok(snapshot)
}

fn owner_inspection(
    host: &Host,
    producer: &ProducerRule,
    cancel: &CancellationToken,
) -> OwnerInspection {
    let inspection_host = host.inspection();
    producer.inspect(
        &svalnir_agent::rules::caches::InspectionHost {
            principal: host.principal,
            locations: &host.locations,
            user_exclusions: &inspection_host.user_exclusions,
            cache_locations: &inspection_host.cache_locations,
            full_disk_access: inspection_host.full_disk_access,
        },
        MAX_PRODUCER_EXECUTABLE_BYTES,
        cancel,
        host.evidence.as_ref(),
    )
}

/// The checks of `request` that read nothing: the rule, its lifecycle
/// state, and the consent to a clear, with the shared checks and the codes
/// of the CLI.
///
/// # Errors
///
/// Returns the refusal with its code.
pub(super) fn check_request(
    registry: &ReviewedRules,
    request: &CleanupRequest,
) -> Result<(), ActionState> {
    let include_clear: bool = request.options.include_clear;
    let checked: Result<(), RuleSelectionError> = match request.kind {
        PlanKind::Evict => cleanup::evict_rule(registry, &request.rule, include_clear).map(drop),
        PlanKind::Owner => cleanup::owner_rule(registry, &request.rule, include_clear).map(drop),
        // A Trash plan of scan entries has no rule, and the plan of a
        // worktree resolves its rule when it is made.
        PlanKind::Trash | PlanKind::Worktree => Ok(()),
    };
    checked.map_err(|error| ActionState::refused(error.code()))
}

/// The inputs of the plan builder of one request.
pub(super) struct PlanInputs<'a> {
    pub(super) policy_revision: PolicyRevisionId,
    pub(super) config: ValidatedConfig,
    pub(super) clock: &'a EvaluationClock,
    pub(super) wall: WallTime,
    pub(super) state_directory: Option<&'a Path>,
    /// The home directory and the process evidence.
    pub(super) environment: &'a LiveEnvironment,
    /// Stops the discovery and the measurement when the dialog closes or a
    /// newer request replaces this one.
    pub(super) cancel: &'a CancellationToken,
}

pub(super) fn plan_refusal(error: &ManualPlanError) -> ActionState {
    ActionState::refused(match error {
        ManualPlanError::Identity => "identity_unavailable",
        ManualPlanError::Build(PlanBuildError::ScanChanged) => "scan_stale",
        ManualPlanError::Build(PlanBuildError::Rule(_)) => "rule_mode_not_validated",
        ManualPlanError::Build(PlanBuildError::UnsupportedExecutor) => "helper_not_available",
        ManualPlanError::Build(PlanBuildError::Authority | PlanBuildError::Principal) => {
            "plan_authority_not_usable"
        }
        ManualPlanError::Build(PlanBuildError::Lifetime | PlanBuildError::Limits) => {
            "plan_limits_not_usable"
        }
        ManualPlanError::Build(_) => "plan_not_buildable",
    })
}

/// Makes the sealed plan of `request`, after [`check_request`] and the gate
/// of the agent. Nothing is recorded.
///
/// # Errors
///
/// Returns the refusal with its code.
pub(super) fn build(
    registry: &ReviewedRules,
    request: &CleanupRequest,
    inputs: &PlanInputs<'_>,
) -> Result<CleanupProposal, ActionState> {
    let host: Host = Host::new(
        inputs.config.clone(),
        inputs.state_directory,
        inputs.environment,
    );
    let home: Option<LosslessPath> = host
        .locations
        .home_directory()
        .and_then(|home| LosslessPath::from_path(home).ok());
    let plan_text: String = svalnir_agent::client::new_id("plan");
    let principal = svalnir_agent::client::principal(ClientRole::Gui);
    let plan_inputs = ManualPlanInputs {
        plan_text: &plan_text,
        principal: &principal,
        policy_revision: &inputs.policy_revision,
        config: &inputs.config,
        clock: inputs.clock,
        created_wall: inputs.wall,
        home_directory: home.as_ref(),
    };
    let mut proposal: CleanupProposal = match request.kind {
        PlanKind::Evict => build_evict(registry, request, &host, &plan_inputs, inputs.cancel)?,
        PlanKind::Owner => build_owner(registry, request, &host, &plan_inputs, inputs.cancel)?,
        PlanKind::Trash => {
            return match request.selection.as_ref() {
                Some(selection) => match &selection.source {
                    TrashSource::Duplicates(result_id) => super::live_duplicates::build(
                        request,
                        result_id,
                        &selection.entries,
                        inputs,
                        &plan_inputs,
                    ),
                    TrashSource::Scan(_) => build_trash(request, inputs, &plan_inputs),
                },
                None => build_trash(request, inputs, &plan_inputs),
            };
        }
        PlanKind::Worktree => return build_worktree(registry, request, &host, &plan_inputs),
    };
    proposal.clear = cleanup::needs_clear_consent(registry, &request.rule);
    Ok(proposal)
}

/// The saved scan `scan_id` of the catalog store of `state_directory`, with
/// the schema version of this build. The window never creates the store.
fn saved_scan(state_directory: Option<&Path>, scan_id: &ScanId) -> Result<ScanResult, ActionState> {
    let directory: &Path =
        state_directory.ok_or(ActionState::Unavailable(Unavailable::NoStateDirectory))?;
    let path: PathBuf = directory.join("catalog.sqlite");
    // Only a missing file is "no saved scan"; another error is a store
    // problem, as for `clean plan --scan`.
    match std::fs::metadata(&path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => return Err(ActionState::refused("scan_not_found")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(ActionState::refused("scan_not_found"));
        }
        Err(_) => return Err(ActionState::refused("state_store_unavailable")),
    }
    let store: Store = Store::open_read_only(&path)
        .map_err(|_| ActionState::refused("state_store_unavailable"))?;
    match svalnir_agent::client::storage::saved_scan(&store, scan_id) {
        Ok(Some(saved)) => Ok(saved.result),
        Ok(None) => Err(ActionState::refused("scan_not_found")),
        Err(svalnir_agent::client::storage::SavedScanError::Store(_)) => {
            Err(ActionState::refused("state_store_unavailable"))
        }
        Err(svalnir_agent::client::storage::SavedScanError::Unreadable) => {
            Err(ActionState::refused("scan_record_unreadable"))
        }
    }
}

/// Makes the Trash plan of the selected entries of a saved scan
/// (`STOR-13`) with the functions that `clean plan --mode trash --scan
/// SCAN_ID --entry PATH` uses: the plan has exactly the selected entries
/// that are still the objects of the scan. Nothing is recorded.
fn build_trash(
    request: &CleanupRequest,
    inputs: &PlanInputs<'_>,
    plan: &ManualPlanInputs<'_>,
) -> Result<CleanupProposal, ActionState> {
    let selection = request
        .selection
        .as_ref()
        .filter(|selection| !selection.entries.is_empty())
        .ok_or_else(|| ActionState::refused("entry_not_in_scan"))?;
    let TrashSource::Scan(scan_id) = &selection.source else {
        return Err(ActionState::refused("entry_not_in_scan"));
    };
    let scan_id: ScanId =
        ScanId::new(scan_id.clone()).map_err(|_| ActionState::refused("invalid_scan_id"))?;
    let scan: ScanResult = saved_scan(inputs.state_directory, &scan_id)?;
    // Each selected entry must be an entry of the scan record, exactly; the
    // scan root is the cleanup root and never a target.
    let recorded: BTreeSet<&LosslessPath> = trash::recorded_paths(&scan)
        .filter(|path| **path != scan.root)
        .collect();
    let mut named: BTreeSet<LosslessPath> = BTreeSet::new();
    for entry in &selection.entries {
        let path: LosslessPath = LosslessPath::from_path(entry)
            .map_err(|_| ActionState::refused("entry_not_in_scan"))?;
        if !recorded.contains(&path) {
            return Err(ActionState::refused("entry_not_in_scan"));
        }
        named.insert(path);
    }
    let root = trash::scan_root(&scan).map_err(|error| {
        ActionState::refused(match error {
            trash::ScanRootError::RootWithoutComponent => "plan_not_buildable",
            trash::ScanRootError::Stale(_) => "scan_stale",
            trash::ScanRootError::VolumeIdentity => "volume_identity_unavailable",
            trash::ScanRootError::Identity => "identity_unavailable",
        })
    })?;
    let home: Option<PathBuf> = inputs
        .environment
        .home
        .as_ref()
        .and_then(|home| std::fs::canonicalize(home).ok());
    let state_directory: Option<PathBuf> = inputs
        .state_directory
        .and_then(|directory| std::fs::canonicalize(directory).ok());
    let selected = trash::select_entries(
        &scan,
        &trash::SelectionInputs {
            root: &root,
            permanent: false,
            plan_text: plan.plan_text,
            home: home.as_deref(),
            state_directory: state_directory.as_deref(),
            named: Some(&named),
        },
    )
    .map_err(|_| ActionState::refused("identity_unavailable"))?;
    let plan_id: PlanId =
        PlanId::new(plan.plan_text).map_err(|_| ActionState::refused("identity_unavailable"))?;
    let outcome: PlanOutcome = trash::build_scan_plan(
        &trash::ScanPlanInputs {
            plan_id: &plan_id,
            principal: plan.principal,
            policy_revision: plan.policy_revision,
            config: plan.config,
            clock: plan.clock,
            created_wall: plan.created_wall,
            home: plan.home_directory,
            permanent: false,
            entries: &selected.entries,
            preset: None,
        },
        scan.started.wall,
    )
    .map_err(|error| plan_refusal(&ManualPlanError::Build(error)))?;
    if let Some(refusal) = trash::protection_refusal(&outcome) {
        return Err(ActionState::refused(refusal.code()));
    }
    let explanation: PlanExplanation = explain(&outcome, plan.clock);
    let mut proposal: CleanupProposal = proposal_of(request, &outcome, &explanation);
    proposal.permanent = false;
    // A move to the Trash is not reclaimed capacity.
    proposal.estimate = None;
    TRASH_STATEMENT.clone_into(&mut proposal.estimate_statement);
    proposal.warnings = trash::repository_warnings(&explanation)
        .iter()
        .map(|warning| {
            repository_warning(
                &warning.entry.display_label(),
                warning.code,
                warning
                    .path
                    .as_ref()
                    .map(LosslessPath::display_label)
                    .as_deref(),
            )
        })
        .collect();
    // An entry that changed since the scan is left out with its reason.
    for stale in &selected.stale {
        proposal.omitted_count += 1;
        if proposal.omitted.len() < TARGET_LIMIT {
            proposal
                .omitted
                .push((stale.path.display_label(), stale.reason.to_owned()));
        }
    }
    Ok(proposal)
}

fn build_evict(
    registry: &ReviewedRules,
    request: &CleanupRequest,
    host: &Host,
    inputs: &ManualPlanInputs<'_>,
    cancel: &CancellationToken,
) -> Result<CleanupProposal, ActionState> {
    let rule: &Rule = cleanup::evict_rule(registry, &request.rule, request.options.include_clear)
        .map_err(|error| ActionState::refused(error.code()))?;
    let roots: Option<ProjectRoots> = if request.rule == PROJECT_RULE_ID {
        Some(host.project_roots(true).map_err(ActionState::refused)?)
    } else {
        None
    };
    let discovery: EvictionDiscovery = cleanup::discover_for_manual_eviction(
        registry,
        rule,
        &host.manual(),
        host.evidence.as_ref(),
        &EvictDiscovery {
            config: &host.config,
            roots: roots.as_ref().map(|roots| &roots.roots),
            include_active: request.options.include_active,
            allow_unmarked: request.options.allow_unmarked,
            keep_newest_checkouts: None,
        },
        cancel,
    );
    // A cancelled discovery has a part of the candidates: no plan is made
    // from a part.
    if cancel.is_cancelled() {
        return Err(ActionState::refused("discovery_not_complete"));
    }
    let (selected, below): (Vec<EvictionCandidate>, Vec<EvictionCandidate>) =
        cleanup::split_min_size(
            &discovery.candidates,
            request.options.min_size.map(Bytes::new),
        );
    let entries: Vec<CleanupEntry> =
        cleanup::eviction_entries(&selected, inputs).map_err(|error| plan_refusal(&error))?;
    let outcome: PlanOutcome = cleanup::build_eviction_plan(registry, rule, &entries, None, inputs)
        .map_err(|error| plan_refusal(&error))?;
    let mut proposal: CleanupProposal =
        proposal_of(request, &outcome, &explain(&outcome, inputs.clock));
    add_discovery_notes(&mut proposal, &discovery, &below);
    Ok(proposal)
}

/// Makes the plan of one linked worktree (`WT-03`) with the function that
/// `clean plan --mode trash --rule git.linked-worktree --worktree PATH`
/// uses: a new inspection of the worktree, the refusals of the rule, and
/// the sealed binding. Nothing is recorded.
fn build_worktree(
    registry: &ReviewedRules,
    request: &CleanupRequest,
    host: &Host,
    inputs: &ManualPlanInputs<'_>,
) -> Result<CleanupProposal, ActionState> {
    let selection: &WorktreeSelection = request
        .worktree
        .as_ref()
        .ok_or_else(|| ActionState::refused("worktree_required"))?;
    let planned: cleanup::WorktreePlan = cleanup::plan_worktree(
        registry,
        &host.manual(),
        host.evidence.as_ref(),
        &selection.path,
        selection.with_work,
        inputs,
    )
    .map_err(|error| match error {
        cleanup::WorktreePlanError::Refused(code) => ActionState::refused(code),
        cleanup::WorktreePlanError::Plan(error) => plan_refusal(&error),
    })?;
    let explanation: PlanExplanation = explain(&planned.outcome, inputs.clock);
    let mut proposal: CleanupProposal = proposal_of(request, &planned.outcome, &explanation);
    proposal.permanent = false;
    // A move to the Trash is not reclaimed capacity.
    proposal.estimate = None;
    TRASH_STATEMENT.clone_into(&mut proposal.estimate_statement);
    proposal.worktree = Some(worktree_confirmation(&planned.subject.binding));
    Ok(proposal)
}

/// Adds to `proposal` the candidates that the minimum size leaves out and
/// the warnings of the discovery. A candidate that a check refused is in
/// the explanation of the plan builder already; a path is listed once.
fn add_discovery_notes(
    proposal: &mut CleanupProposal,
    discovery: &EvictionDiscovery,
    below: &[EvictionCandidate],
) {
    // The plan builder names a candidate that a check of the rule refused
    // `eligibility_not_satisfied`; the discovery has the reasons of the
    // rule, which say more, so they replace it in place.
    for candidate in discovery
        .candidates
        .iter()
        .filter(|candidate| !candidate.discovered.blockers.is_empty())
    {
        let path: String = candidate.candidate.candidate.path.display_label();
        if let (Some(listed), Some(reasons)) = (
            proposal
                .omitted
                .iter_mut()
                .find(|(listed, _)| *listed == path),
            blocker_names(candidate),
        ) {
            listed.1 = reasons;
        }
    }
    for candidate in below {
        let path: String = candidate.candidate.candidate.path.display_label();
        if proposal.omitted.iter().any(|(listed, _)| *listed == path) {
            continue;
        }
        proposal.omitted_count = proposal.omitted_count.saturating_add(1);
        if proposal.omitted.len() < TARGET_LIMIT {
            proposal
                .omitted
                .push((path, "below_minimum_size".to_owned()));
        }
    }
    if !discovery.complete {
        proposal.warnings.push(
            "The discovery stopped at a bound, so the plan can have fewer entries than the rule finds. A later plan can take the others.".to_owned(),
        );
    }
    for root in &discovery.roots {
        if let RootResult::Refused(reason) = &root.result {
            proposal.warnings.push(format!(
                "The root {} was refused ({reason}).",
                path_text(root.path.as_deref())
            ));
        }
    }
}

fn owner_bind_refusal(error: &ProducerBindError) -> ActionState {
    match error {
        ProducerBindError::ClearNotIncluded => ActionState::refused("clear_not_included"),
        ProducerBindError::NoScope(report) => {
            if report.outcome == RootOutcome::Refused(OWNER_SCOPE_UNMARKED) {
                ActionState::refused(OWNER_SCOPE_UNMARKED)
            } else {
                ActionState::refused("owner_scope_unavailable")
            }
        }
        ProducerBindError::Guard(GuardOutcome::Refused { reason, .. }) => {
            ActionState::refused(guard_code(reason))
        }
        ProducerBindError::Guard(_) => ActionState::refused("owner_guard_refused"),
        ProducerBindError::Bind(error) => ActionState::refused(error.as_str()),
        ProducerBindError::SelectionNotValid => ActionState::refused("owner_selection_not_valid"),
    }
}

fn build_owner(
    registry: &ReviewedRules,
    request: &CleanupRequest,
    host: &Host,
    inputs: &ManualPlanInputs<'_>,
    cancel: &CancellationToken,
) -> Result<CleanupProposal, ActionState> {
    let producer: &ProducerRule =
        cleanup::owner_rule(registry, &request.rule, request.options.include_clear)
            .map_err(|error| ActionState::refused(error.code()))?;
    let manual: DiscoveryHost = host.manual();
    let bind_request = cleanup::owner_bind_request(
        host.principal,
        &host.locations,
        &manual.user_exclusions,
        &manual.cache_locations,
        request.options.include_clear,
    );
    let bound: ProducerBinding = producer
        .bind(&bind_request, cancel, &WallScanClock)
        .map_err(|error| owner_bind_refusal(&error))?;
    let outcome: PlanOutcome =
        cleanup::build_owner_operation_plan(registry, &bound, &host.locations, inputs)
            .map_err(|error| plan_refusal(&error))?;
    let explanation: PlanExplanation = explain(&outcome, inputs.clock);
    let mut proposal: CleanupProposal = proposal_of(request, &outcome, &explanation);
    let binding = &bound.binding;
    let command: Option<String> = explanation.targets.iter().find_map(|target| match target {
        TargetExplanation::OwnerOperation {
            executable,
            arguments,
            ..
        } => {
            let mut parts: Vec<String> = Vec::new();
            if let Some(interpreter) = &binding.interpreter {
                parts.push(interpreter.executable.path.display_label());
                parts.extend(interpreter.arguments.iter().cloned());
            }
            parts.push(executable.display_label());
            parts.extend(arguments.iter().cloned());
            Some(parts.join(" "))
        }
        _ => None,
    });
    proposal.owner = Some(OwnerFacts {
        kind: binding.operation.as_str().to_owned(),
        command: command.unwrap_or_default(),
        environment: binding
            .environment
            .iter()
            .map(|entry| format!("{}={}", entry.name, entry.value))
            .collect(),
        effect: producer.spec().effect.to_owned(),
        consequence: producer.spec().regeneration.to_owned(),
        scope: bound.root.binding.path.display().to_string(),
    });
    if producer.spec().whole_cache {
        proposal.warnings.push(
            "The measured size is of the whole cache; the producer removes only a part of it."
                .to_owned(),
        );
    }
    Ok(proposal)
}

/// The proposal of a plan outcome: the targets, the estimate, the entries
/// that the plan leaves out, and the consequence, from the explanation of
/// the plan builder.
pub(super) fn proposal_of(
    request: &CleanupRequest,
    outcome: &PlanOutcome,
    explanation: &PlanExplanation,
) -> CleanupProposal {
    let plan: Option<Arc<Plan>> = outcome.plan.clone().map(Arc::new);
    let mut targets: Vec<CleanupTarget> = Vec::new();
    for target in &explanation.targets {
        let row: CleanupTarget = match target {
            TargetExplanation::File {
                path,
                relative_entry,
                estimate,
                ..
            } => CleanupTarget {
                path: path.as_ref().unwrap_or(relative_entry).display_label(),
                estimate: estimate.estimated_reclaimable_bytes.map(Bytes::get),
            },
            TargetExplanation::OwnerOperation {
                root_path,
                measured,
                ..
            } => CleanupTarget {
                path: root_path.display_label(),
                estimate: measured.private_allocated_bytes.map(Bytes::get),
            },
            TargetExplanation::Application { .. } | TargetExplanation::Process { .. } => continue,
        };
        if targets.len() < TARGET_LIMIT {
            targets.push(row);
        }
    }
    let omitted: Vec<(String, String)> = explanation
        .omitted
        .iter()
        .take(TARGET_LIMIT)
        .map(|omission| {
            (
                omission.path.as_ref().map_or_else(
                    || omission.target_id.to_string(),
                    LosslessPath::display_label,
                ),
                omission
                    .reasons
                    .iter()
                    .map(|reason| cleanup::omission_reason_name(*reason))
                    .collect::<Vec<String>>()
                    .join(", "),
            )
        })
        .collect();
    CleanupProposal {
        rule: request.rule.clone(),
        kind: request.kind,
        plan_id: plan.as_ref().map(|plan| plan.plan_id.to_string()),
        digest: plan.as_ref().map(|plan| plan.digest().to_string()),
        target_count: explanation.totals.targets,
        estimate: explanation
            .totals
            .estimated_reclaimable_bytes
            .map(Bytes::get),
        estimate_statement: explanation.estimate_statement.to_owned(),
        omitted_count: explanation.omitted.len(),
        omitted,
        warnings: Vec::new(),
        owner: None,
        consequence: explanation.consequence_statement.to_owned(),
        // An eviction and an owner command both remove data with no undo.
        permanent: true,
        clear: false,
        expires_at: plan
            .as_deref()
            .map_or_else(SystemTime::now, super::live::expiry_wall),
        plan,
        worktree: None,
        targets,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::cleanup::CleanupOptions;
    use svalnir_agent::rules::{
        ProducerProcesses,
        fixture::{FixtureEnvironment, manual_action_validated},
    };
    use tempfile::TempDir;

    const CARGO: &str = "cargo.registry-cache";

    /// A home directory and a state directory in a temporary directory.
    struct Home {
        _directory: TempDir,
        path: PathBuf,
        state: PathBuf,
    }

    impl Home {
        /// A home with the cache of Cargo: two units of the clear rule and
        /// the index, which the rule keeps.
        fn with_cargo_cache() -> Self {
            let directory: TempDir = tempfile::tempdir().unwrap_or_else(|error| panic!("{error}"));
            // The temporary directory of macOS is below a symbolic link.
            let base: PathBuf =
                std::fs::canonicalize(directory.path()).unwrap_or_else(|error| panic!("{error}"));
            let path: PathBuf = base.join("home");
            let state: PathBuf = path.join("Library/Application Support/Svalnir");
            std::fs::create_dir_all(&state).unwrap_or_else(|error| panic!("{error}"));
            let home = Self {
                _directory: directory,
                path,
                state,
            };
            home.write(
                ".cargo/registry/cache/index.crates.io-1/foo-1.0.0.crate",
                b"crate",
            );
            home.write(
                ".cargo/registry/src/index.crates.io-1/foo-1.0.0/src/lib.rs",
                b"//",
            );
            home.write(".cargo/registry/index/index.crates.io-1/config.json", b"{}");
            home
        }

        fn write(&self, relative: &str, content: &[u8]) {
            let path: PathBuf = self.path.join(relative);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap_or_else(|error| panic!("{error}"));
            }
            std::fs::write(&path, content).unwrap_or_else(|error| panic!("{error}"));
        }

        /// The environment of the home, 30 days later, so each unit is
        /// older than the quiet time of the rule.
        fn environment(&self, producer: ProducerProcesses) -> LiveEnvironment {
            let fixture: FixtureEnvironment = FixtureEnvironment::days_later(30);
            fixture.set_producer(producer);
            LiveEnvironment {
                home: Some(self.path.clone()),
                evidence: Arc::new(fixture),
            }
        }
    }

    fn registry() -> ReviewedRules {
        ReviewedRules::with_fixture_lifecycle(&manual_action_validated())
            .unwrap_or_else(|error| panic!("{error}"))
    }

    fn request(options: CleanupOptions) -> CleanupRequest {
        CleanupRequest {
            rule: CARGO.to_owned(),
            kind: PlanKind::Evict,
            options,
            cancel: CancellationToken::new(),
            selection: None,
            worktree: None,
        }
    }

    fn consent() -> CleanupOptions {
        CleanupOptions {
            include_clear: true,
            ..CleanupOptions::default()
        }
    }

    fn plan(
        home: &Home,
        environment: &LiveEnvironment,
        request: &CleanupRequest,
    ) -> Result<CleanupProposal, ActionState> {
        let config: ValidatedConfig = svalnir_core::config::parse_and_validate(TEMPLATE_DOCUMENT)
            .result
            .unwrap_or_else(|_| panic!("the template validates"));
        let host = svalnir_agent::observe::Host::open().unwrap_or_else(|error| panic!("{error}"));
        let (clock, wall) = svalnir_agent::client::control_time(host.context())
            .unwrap_or_else(|error| panic!("{error:?}"));
        build(
            &registry(),
            request,
            &PlanInputs {
                policy_revision: PolicyRevisionId::new("revision-test")
                    .unwrap_or_else(|error| panic!("{error}")),
                config,
                clock: &clock,
                wall,
                state_directory: Some(&home.state),
                environment,
                cancel: &request.cancel,
            },
        )
    }

    #[test]
    fn a_clear_rule_plan_binds_its_units_and_states_the_clear() {
        let home = Home::with_cargo_cache();
        let environment = home.environment(ProducerProcesses::NotRunning);
        let proposal = plan(&home, &environment, &request(consent()))
            .unwrap_or_else(|state| panic!("{state:?}"));
        assert_eq!(proposal.target_count, 2, "{proposal:?}");
        assert!(proposal.plan.is_some());
        assert!(proposal.clear);
        assert_eq!(proposal.omitted_count, 0, "{proposal:?}");
        assert!(
            proposal
                .targets
                .iter()
                .all(|target| !target.path.contains("index/"))
        );
    }

    #[test]
    fn a_candidate_below_the_minimum_size_is_left_out_once() {
        let home = Home::with_cargo_cache();
        let environment = home.environment(ProducerProcesses::NotRunning);
        let proposal = plan(
            &home,
            &environment,
            &request(CleanupOptions {
                min_size: Some(u64::MAX),
                ..consent()
            }),
        )
        .unwrap_or_else(|state| panic!("{state:?}"));
        assert_eq!(proposal.target_count, 0);
        assert_eq!(proposal.omitted_count, 2, "{proposal:?}");
        assert_eq!(proposal.omitted.len(), 2);
        assert!(
            proposal
                .omitted
                .iter()
                .all(|(_, reason)| reason == "below_minimum_size")
        );
    }

    #[test]
    fn a_blocked_candidate_is_left_out_once_with_its_stable_reason() {
        let home = Home::with_cargo_cache();
        let environment = home.environment(ProducerProcesses::Running);
        let proposal = plan(&home, &environment, &request(consent()))
            .unwrap_or_else(|state| panic!("{state:?}"));
        assert_eq!(proposal.target_count, 0, "{proposal:?}");
        let mut paths: Vec<&str> = proposal
            .omitted
            .iter()
            .map(|(path, _)| path.as_str())
            .collect();
        let listed: usize = paths.len();
        paths.sort_unstable();
        paths.dedup();
        assert_eq!(paths.len(), listed, "a path is listed once: {proposal:?}");
        assert_eq!(proposal.omitted_count, listed, "{proposal:?}");
        assert!(listed > 0, "{proposal:?}");
        assert!(
            proposal
                .omitted
                .iter()
                .all(|(_, reason)| reason.contains("active_producer")
                    && !reason.contains("ActiveProducer")),
            "{proposal:?}"
        );
    }

    #[test]
    fn a_cancelled_discovery_makes_no_plan() {
        let home = Home::with_cargo_cache();
        let environment = home.environment(ProducerProcesses::NotRunning);
        let request = request(consent());
        request.cancel.cancel();
        let result = plan(&home, &environment, &request);
        assert!(
            matches!(&result, Err(ActionState::Refused { code, .. }) if code == "discovery_not_complete"),
            "{result:?}"
        );
    }

    #[test]
    fn generated_inspections_show_proposed_units_without_authority() {
        use svalnir_agent::rules::fixture::{derived_data_root, write_project, write_workspace};
        let home = Home::with_cargo_cache();
        let root = derived_data_root(&home.path);
        std::fs::create_dir_all(&root).unwrap();
        let project = write_workspace(&home.path.join("src"), "App").unwrap();
        write_project(&root, "App-abcdefghijklmnopqrstuvwxyzab", &project).unwrap();
        let snapshot = inspect_rules(
            &ReviewedRules::new().unwrap(),
            Some(&home.state),
            &home.environment(ProducerProcesses::NotRunning),
            &CancellationToken::new(),
        )
        .unwrap();
        let xcode = snapshot
            .rules
            .iter()
            .find(|rule| rule.rule == "xcode.inactive-derived-data")
            .unwrap();
        assert!(xcode.units.iter().any(|unit| unit.size.is_some()));
        assert!(!xcode.permits_plan);
        assert!(
            snapshot
                .rules
                .iter()
                .any(|rule| rule.rule == "svalnir.expired-temporary" && !rule.permits_plan)
        );
        assert!(root.exists());
    }

    #[test]
    fn a_cancelled_inspection_gives_no_snapshot() {
        let home = Home::with_cargo_cache();
        let environment = home.environment(ProducerProcesses::NotRunning);
        let cancel = CancellationToken::new();
        cancel.cancel();
        let result = inspect_rules(&registry(), Some(&home.state), &environment, &cancel);
        assert!(
            matches!(&result, Err(reason) if reason == INSPECTION_CANCELLED),
            "{result:?}"
        );
    }

    #[test]
    fn the_inspection_lists_the_units_of_a_clear_rule_and_the_problem_of_a_rule_with_no_root() {
        let home = Home::with_cargo_cache();
        let environment = home.environment(ProducerProcesses::NotRunning);
        let snapshot = inspect_rules(
            &registry(),
            Some(&home.state),
            &environment,
            &CancellationToken::new(),
        )
        .unwrap_or_else(|reason| panic!("{reason}"));
        let cargo = snapshot
            .rules
            .iter()
            .find(|rule| rule.rule == CARGO)
            .unwrap_or_else(|| panic!("no clear rule"));
        assert_eq!(cargo.family, RuleFamily::Clear);
        assert!(cargo.needs_clear && cargo.permits_plan);
        assert_eq!(cargo.units.len(), 2, "{cargo:?}");
        assert!(
            cargo.units.iter().all(|unit| unit.reason.is_none()),
            "{cargo:?}"
        );
        let project = snapshot
            .rules
            .iter()
            .find(|rule| rule.rule == PROJECT_RULE_ID)
            .unwrap_or_else(|| panic!("no project rule"));
        assert!(
            project
                .problem
                .as_deref()
                .is_some_and(|problem| problem.contains("no_search_roots")),
            "{project:?}"
        );
        let xcode = snapshot
            .rules
            .iter()
            .find(|rule| rule.rule == "xcode.inactive-derived-data")
            .unwrap_or_else(|| panic!("no xcode rule"));
        assert!(
            xcode
                .layouts
                .iter()
                .any(|(layout, _)| layout == XCODE_ORPHAN_LAYOUT)
        );
    }
}
