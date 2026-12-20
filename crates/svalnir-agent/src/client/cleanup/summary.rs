//! The inspection summary of all rules (`docs/CLEANUP_RULES.md` section 13,
//! "Inspection summary"): `svalnir clean inspect --all`, the `inspect` tool
//! of `svalnir mcp` with `all`, and `svalnir clean explain` call
//! [`inspect_each_rule`].
//!
//! The functions are read-only. Each inspection of a rule keeps its own
//! bounds; [`inspect_each_rule`] reads the cancellation between two rules
//! and gives no result when the cancellation is set. A rule that fails
//! gives a record with the stable code of the failure, and the other rules
//! continue.

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use serde::Serialize;
use svalnir_core::action::OwnerOperationKind;
use svalnir_core::config::ValidatedConfig;
use svalnir_core::digest::ContentDigest;
use svalnir_core::file::LosslessPath;
use svalnir_core::quantity::Bytes;
use svalnir_core::rule::{CandidateEligibility, LifecycleState, Rule, RuleMode, RuleRegistry as _};

use super::{MiseRequest, ProjectRoots, permits_evict, permits_owner, project_roots};
use crate::rules::caches::{
    CacheInspection, CacheMeasurement, InspectionHost, InspectionLimits, ReclaimFigure,
    RootOutcome, UnitOutcome,
};
use crate::rules::clear::ClearRootEntry;
use crate::rules::models::StoreOutcome;
use crate::rules::producers::{GuardOutcome, MAX_PRODUCER_EXECUTABLE_BYTES, OwnerInspection};
use crate::rules::projects::{
    MiseState, PROJECT_RULE_ID, ProjectLimits, ProjectUnitOutcome, SearchCompletion,
    SearchRootOutcome, SearchRootReport,
};
use crate::rules::{
    DiscoveryEnvironment, DiscoveryHost, EXPIRED_TEMPORARY_RULE_ID, EvictionDiscovery,
    ReviewedRules, RootResult, SizeMeasure, XCODE_DERIVED_DATA_RULE_ID,
};
use crate::scan::CancellationToken;

use crate::store::{MAX_RULE_TOTALS, RuleTotal};

fn project_parameters(config: &ValidatedConfig) -> Option<ContentDigest> {
    let project = &config.cleanup().projects;
    let limits = ProjectLimits::default();
    let layouts: Vec<_> = project
        .layouts
        .iter()
        .map(|layout| {
            (
                &layout.directory,
                &layout.markers,
                &layout.inner_marker,
                &layout.protected,
                layout.quiet_period,
            )
        })
        .collect();
    let search_roots: std::collections::BTreeSet<_> = project.search_roots.iter().collect();
    ContentDigest::of_json(&(
        search_roots,
        project.quiet_period,
        project.paseo_agents,
        project.paseo_executable.as_ref().map(ToString::to_string),
        project
            .claude_config_dirs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        &project.busy_markers,
        layouts,
        (
            limits.max_depth,
            limits.max_directories,
            limits.max_units,
            limits.max_duration,
        ),
    ))
    .ok()
}

fn comparison_key(record: &RuleRecord, config: &ValidatedConfig) -> Option<String> {
    if record.roots.is_empty() {
        return None;
    }
    let mut roots = Vec::with_capacity(record.roots.len());
    for root in &record.roots {
        let path = root.path.as_deref()?;
        let identity = match root.problem.as_deref() {
            Some("root_absent") => None,
            None => {
                let info = std::fs::symlink_metadata(path).ok()?;
                if info.is_symlink() {
                    return None;
                }
                Some((info.dev(), info.ino()))
            }
            _ => return None,
        };
        roots.push((path.as_os_str().as_encoded_bytes(), identity));
    }
    roots.sort_unstable();
    let exclusions: std::collections::BTreeSet<_> = config
        .protections()
        .excluded_paths
        .iter()
        .chain(&config.disk_guard().exclusions.paths)
        .map(ToString::to_string)
        .collect();
    let project = if record.rule.reference.id.as_str() == PROJECT_RULE_ID {
        Some(project_parameters(config)?)
    } else {
        None
    };
    let limits = InspectionLimits::default();
    let mut basis = None;
    for unit in &record.units {
        let current = unit.reclaim?.basis;
        if unit.partial || basis.is_some_and(|previous| previous != current) {
            return None;
        }
        basis = Some(current);
    }
    let scope = ContentDigest::of_json(&(
        "rule-total-v2",
        &*record.rule,
        roots,
        exclusions,
        project,
        limits.max_entries_per_unit,
        limits.max_depth,
    ))
    .ok()?;
    let measure = match basis {
        Some(ReclaimBasis::PrivateAllocated) => "private",
        Some(ReclaimBasis::AllocatedUpperBound) => "allocated",
        None => "empty",
    };
    Some(format!("{scope}|{measure}"))
}

#[must_use]
pub fn rule_totals(records: &[RuleRecord], config: &ValidatedConfig) -> Vec<RuleTotal> {
    records
        .iter()
        .take(MAX_RULE_TOTALS)
        .map(|record| {
            let comparison_key = (record.complete
                && matches!(record.status, InspectionStatus::Inspected))
            .then(|| comparison_key(record, config))
            .flatten();
            let unit_bytes = record
                .units
                .iter()
                .filter_map(|unit| unit.reclaim)
                .fold(0_u64, |sum, reclaim| {
                    sum.saturating_add(reclaim.bytes.get())
                });
            RuleTotal {
                rule_id: record.rule.reference.id.as_str().to_owned(),
                complete: comparison_key.is_some() && i64::try_from(unit_bytes).is_ok(),
                comparison_key,
                unit_bytes,
                units: u64::try_from(record.units.len()).unwrap_or(u64::MAX),
            }
        })
        .collect()
}

/// The kind of a rule in the summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    /// A rule with the manual or the automatic eviction that is not a clear
    /// rule and has no owner operation.
    Evict,
    /// A clear rule.
    Clear,
    /// A rule whose owner command has the kind `prune`.
    OwnerPrune,
    /// A rule whose owner command has the kind `clear`.
    OwnerClear,
    /// A rule with the inspection mode only.
    InspectionOnly,
}

/// The mode class of a rule: the class that the lifecycle state of the rule
/// permits now. The variants are in the sequence of the totals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModeClass {
    /// A layout permits the automatic eviction, and the guard that the
    /// configuration requests approves the rule.
    Automatic,
    /// A layout permits the manual eviction.
    ManualEviction,
    /// A clear rule with a layout that permits the manual eviction.
    ManualEvictionWithConsent,
    /// A rule with an owner operation whose scope layout permits a manual
    /// action.
    OwnerOperation,
    /// Each other rule.
    InspectionOnly,
}

impl ModeClass {
    /// Each class, in the sequence of the totals.
    pub const ALL: [Self; 5] = [
        Self::Automatic,
        Self::ManualEviction,
        Self::ManualEvictionWithConsent,
        Self::OwnerOperation,
        Self::InspectionOnly,
    ];

    /// The serialized name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Automatic => "automatic",
            Self::ManualEviction => "manual_eviction",
            Self::ManualEvictionWithConsent => "manual_eviction_with_consent",
            Self::OwnerOperation => "owner_operation",
            Self::InspectionOnly => "inspection_only",
        }
    }
}

impl RuleKind {
    /// The serialized name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Evict => "evict",
            Self::Clear => "clear",
            Self::OwnerPrune => "owner_prune",
            Self::OwnerClear => "owner_clear",
            Self::InspectionOnly => "inspection_only",
        }
    }
}

/// What the reclaim figure of a unit is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReclaimBasis {
    /// The private allocated bytes of the unit.
    PrivateAllocated,
    /// The allocated bytes of the unit, an upper estimate.
    AllocatedUpperBound,
}

/// The reclaim figure of one unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct UnitReclaim {
    /// The estimate.
    pub bytes: Bytes,
    /// What the estimate is.
    pub basis: ReclaimBasis,
}

/// One unit that the inspection of a rule found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitRecord {
    /// The path of the unit.
    pub path: PathBuf,
    /// The layout of the unit, when the inspection gives it.
    pub layout: Option<String>,
    /// The reclaim figure, or `None` when the unit has none.
    pub reclaim: Option<UnitReclaim>,
    /// The shared bytes of the complete clone families of the unit, when
    /// they are known. Not a reclaim figure.
    pub shared_bytes: Option<Bytes>,
    /// The stable reasons that the unit is refused or not eligible now.
    /// Empty for a unit that each check of the inspection accepts.
    pub refusals: Vec<String>,
    /// The evidence of the ten eligibility predicates, for a unit of a
    /// discovery (a clear rule). `None` for a unit of an inspection.
    pub eligibility: Option<CandidateEligibility>,
    /// True when a region of the unit could not be measured.
    pub partial: bool,
}

impl UnitRecord {
    fn new(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            layout: None,
            reclaim: None,
            shared_bytes: None,
            refusals: Vec::new(),
            eligibility: None,
            partial: false,
        }
    }

    fn refused(path: &Path, reason: &str) -> Self {
        Self {
            refusals: vec![reason.to_owned()],
            ..Self::new(path)
        }
    }

    fn measured(path: &Path, measurement: &CacheMeasurement) -> Self {
        let reclaim: Option<UnitReclaim> = match measurement.reclaim {
            ReclaimFigure::PrivateAllocated { bytes } => Some(UnitReclaim {
                bytes,
                basis: ReclaimBasis::PrivateAllocated,
            }),
            ReclaimFigure::AllocatedUpperBound { bytes } => Some(UnitReclaim {
                bytes,
                basis: ReclaimBasis::AllocatedUpperBound,
            }),
            ReclaimFigure::NotKnownLinkedIntoProjects | ReclaimFigure::NotKnownClonedStorage => {
                None
            }
        };
        Self {
            reclaim,
            shared_bytes: measurement.complete_family_shared_bytes.value(),
            partial: measurement.partial,
            ..Self::new(path)
        }
    }

    /// Whether the unit has no refusal.
    #[must_use]
    pub fn is_eligible(&self) -> bool {
        self.refusals.is_empty()
    }
}

/// One root of a rule, with its state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootRecord {
    /// The path, when the root has one.
    pub path: Option<PathBuf>,
    /// `None` when the root was examined or resolved; else the stable
    /// reason.
    pub problem: Option<String>,
}

/// The status of the inspection of one rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum InspectionStatus {
    /// The inspection ran.
    Inspected,
    /// The inspection failed; the other rules continued.
    Failed {
        /// The stable code and the message.
        error: RuleFailure,
    },
    /// This build has no inspection of the rule.
    NotAvailable,
}

/// The failure of the inspection of one rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleFailure {
    /// The stable code.
    pub code: String,
    /// A message for a person.
    pub message: String,
}

/// The inspection of one rule, in the form that the summary and the
/// explanation of a path read.
#[derive(Debug, Clone)]
pub struct RuleRecord {
    /// The rule revision.
    pub rule: Rule,
    /// The kind of the rule.
    pub kind: RuleKind,
    /// The mode class that its lifecycle state permits now.
    pub mode_class: ModeClass,
    /// The lifecycle state of each layout, one time each, joined with
    /// `, `.
    pub lifecycle: String,
    /// The status of the inspection.
    pub status: InspectionStatus,
    /// Each root.
    pub roots: Vec<RootRecord>,
    /// Each unit.
    pub units: Vec<UnitRecord>,
    /// False when a bound stopped the inspection, a region could not be
    /// measured, or a root that exists was not examined.
    pub complete: bool,
}

/// The serialized name of a lifecycle state.
#[must_use]
pub const fn lifecycle_name(state: &LifecycleState) -> &'static str {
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

/// The lifecycle state of each layout of `rule`, one time each, joined
/// with `, `.
#[must_use]
pub fn lifecycle_text(rule: &Rule) -> String {
    let mut states: Vec<&'static str> = Vec::new();
    for layout in &rule.layouts {
        let name: &'static str = lifecycle_name(&layout.lifecycle);
        if !states.contains(&name) {
            states.push(name);
        }
    }
    if states.is_empty() {
        "proposed".to_owned()
    } else {
        states.join(", ")
    }
}

/// The kind of `rule` in `registry`.
#[must_use]
pub fn rule_kind(registry: &ReviewedRules, rule: &Rule) -> RuleKind {
    let id: &str = rule.reference.id.as_str();
    if let Some(producer) = registry.producer(id) {
        return match producer.spec().kind {
            OwnerOperationKind::Clear => RuleKind::OwnerClear,
            OwnerOperationKind::Prune => RuleKind::OwnerPrune,
        };
    }
    // An inspection-only rule of the clear module has no removal mode, so
    // it is not a clear rule for the user.
    if registry
        .clear_rule(id)
        .is_some_and(|clear| !crate::rules::clear::is_inspection_only(clear.spec()))
    {
        return RuleKind::Clear;
    }
    if rule
        .modes
        .iter()
        .any(|mode| matches!(mode, RuleMode::ManualEviction | RuleMode::AutomaticEviction))
    {
        RuleKind::Evict
    } else {
        RuleKind::InspectionOnly
    }
}

/// The mode class of `rule`: the class that its lifecycle state permits
/// now. `config` gives the guard that can approve an automatic eviction.
#[must_use]
pub fn mode_class(registry: &ReviewedRules, rule: &Rule, config: &ValidatedConfig) -> ModeClass {
    let id: &str = rule.reference.id.as_str();
    let guard = config.disk_guard();
    let automatic: bool = rule.modes.contains(&RuleMode::AutomaticEviction)
        && rule
            .layouts
            .iter()
            .any(|layout| layout.permits(&RuleMode::AutomaticEviction))
        && guard.enabled
        && guard
            .approved_rules
            .iter()
            .any(|approved| approved.as_str() == id);
    if automatic {
        return ModeClass::Automatic;
    }
    if let Some(producer) = registry.producer(id)
        && permits_owner(producer)
    {
        return ModeClass::OwnerOperation;
    }
    if rule.modes.contains(&RuleMode::ManualEviction) && permits_evict(registry, rule) {
        return if registry.clear_rule(id).is_some() {
            ModeClass::ManualEvictionWithConsent
        } else {
            ModeClass::ManualEviction
        };
    }
    ModeClass::InspectionOnly
}

/// The inputs of the inspection of each rule.
#[derive(Clone, Copy)]
pub struct SummaryInputs<'a> {
    /// The rule registry.
    pub registry: &'a ReviewedRules,
    /// The configuration: the search roots, the configured cache locations,
    /// and the guard that can approve an automatic eviction.
    pub config: &'a ValidatedConfig,
    /// The host of an inspection ([`DiscoveryHost::automatic`]).
    pub host: &'a DiscoveryHost,
    /// The clock and the process evidence.
    pub environment: &'a dyn DiscoveryEnvironment,
    /// The read of mise for the rules that search projects.
    pub mise: MiseRequest<'a>,
}

impl std::fmt::Debug for SummaryInputs<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SummaryInputs")
            .field("mise", &self.mise)
            .finish_non_exhaustive()
    }
}

/// The cancellation stopped the summary. It has no result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SummaryCancelled;

impl SummaryInputs<'_> {
    fn inspection_host(&self) -> InspectionHost<'_> {
        InspectionHost {
            principal: self.host.principal,
            locations: &self.host.locations,
            user_exclusions: &self.host.user_exclusions,
            cache_locations: &self.host.cache_locations,
            full_disk_access: self.host.full_disk_access,
        }
    }

    /// The roots of a rule that searches projects, or the stable code of
    /// the failure.
    fn project_roots(&self, with_mise: bool) -> Result<ProjectRoots, RuleFailure> {
        let home: &Path = self
            .host
            .locations
            .home_directory()
            .ok_or_else(|| RuleFailure {
                code: "home_directory_unavailable".to_owned(),
                message: "the home directory of the user is not known".to_owned(),
            })?;
        let roots: ProjectRoots = project_roots(
            self.config,
            home,
            Vec::new(),
            MiseRequest {
                read: with_mise && self.mise.read,
                ..self.mise
            },
            self.host.principal,
        )
        .map_err(|_| RuleFailure {
            code: "too_many_search_roots".to_owned(),
            message: "the configuration and mise give more than 16 search roots or more than 256 project roots".to_owned(),
        })?;
        if roots.roots.is_empty() {
            return Err(RuleFailure {
                code: "no_search_roots".to_owned(),
                message: "the rule has no root: set `[cleanup.projects].search_roots`, or let mise record a project".to_owned(),
            });
        }
        Ok(roots)
    }
}

fn root_outcome_problem(outcome: RootOutcome) -> Option<String> {
    match outcome {
        RootOutcome::Examined => None,
        RootOutcome::Absent => Some("root_absent".to_owned()),
        RootOutcome::NoPath => Some("root_not_resolved".to_owned()),
        RootOutcome::Refused(reason) => Some(reason.to_owned()),
    }
}

fn search_root_record(root: &SearchRootReport) -> Option<RootRecord> {
    let problem = match &root.outcome {
        SearchRootOutcome::Examined(SearchCompletion::Complete)
            if root.unreadable_directories == 0 =>
        {
            None
        }
        SearchRootOutcome::Examined(_) => Some("incomplete_search".to_owned()),
        SearchRootOutcome::Absent => Some("root_absent".to_owned()),
        SearchRootOutcome::Refused(reason) => Some((*reason).to_owned()),
        SearchRootOutcome::Covered(_) => return None,
    };
    Some(RootRecord {
        path: root.path.clone(),
        problem,
    })
}

fn add_cache(record: &mut RuleRecord, cache: &CacheInspection) {
    for root in &cache.roots {
        record.roots.push(RootRecord {
            path: root.path.clone(),
            problem: root_outcome_problem(root.outcome),
        });
        for unit in &root.units {
            let mut row: UnitRecord = match &unit.outcome {
                UnitOutcome::Measured(measurement) => UnitRecord::measured(&unit.path, measurement),
                UnitOutcome::Absent => continue,
                UnitOutcome::UnsupportedLayout => {
                    UnitRecord::refused(&unit.path, "unsupported_layout")
                }
                UnitOutcome::Refused { reason } => UnitRecord::refused(&unit.path, reason),
            };
            row.layout = Some(unit.layout.to_owned());
            record.units.push(row);
        }
    }
}

/// The rows of `application.cache-inventory`. A unit has no reclaim
/// figure: the rule has no removal mode.
fn add_application_caches(
    inputs: &SummaryInputs<'_>,
    record: &mut RuleRecord,
    cancel: &CancellationToken,
) {
    use crate::rules::app_caches::{
        AppCacheHost, AppCacheRootOutcome, AppCacheUnitOutcome, InstalledIdentifiers,
    };
    let installed: InstalledIdentifiers = installed_identifiers(
        inputs.host.locations.home_directory(),
        inputs.host.full_disk_access,
        cancel,
    );
    let inspection = inputs.registry.app_caches().inspect(
        AppCacheHost {
            principal: inputs.host.principal,
            locations: &inputs.host.locations,
            user_exclusions: &inputs.host.user_exclusions,
            full_disk_access: inputs.host.full_disk_access,
        },
        &installed,
        crate::apps::MeasureLimits::default(),
        cancel,
        &crate::scan::WallScanClock,
    );
    for root in &inspection.roots {
        record.roots.push(RootRecord {
            path: root.path.clone(),
            problem: match root.outcome {
                AppCacheRootOutcome::Examined => None,
                AppCacheRootOutcome::Absent => Some("root_absent".to_owned()),
                AppCacheRootOutcome::Refused(reason) => Some(reason.to_owned()),
            },
        });
        if root.units_omitted > 0 {
            record.complete = false;
        }
        for unit in &root.units {
            let mut row: UnitRecord = match &unit.outcome {
                AppCacheUnitOutcome::Measured { size } => {
                    let mut row: UnitRecord = UnitRecord::new(&unit.path);
                    row.partial = size.allocated().is_none_or(|(_, complete)| !complete);
                    row
                }
                AppCacheUnitOutcome::SymbolicLink => {
                    UnitRecord::refused(&unit.path, "symbolic_link")
                }
                AppCacheUnitOutcome::ExcludedPath => {
                    UnitRecord::refused(&unit.path, "excluded_path")
                }
                AppCacheUnitOutcome::Protected => UnitRecord::refused(&unit.path, "protected"),
            };
            row.layout = Some(unit.layout.to_owned());
            record.units.push(row);
        }
    }
}

/// The identifiers of the installed applications, from the application
/// inventory with no size measurement. A test build reads only the
/// `Applications` folder of the home directory, so that no test reads the
/// bundles of the host.
#[must_use]
pub fn installed_identifiers(
    home: Option<&Path>,
    access: crate::scan::FullDiskAccess,
    cancel: &CancellationToken,
) -> crate::rules::app_caches::InstalledIdentifiers {
    let mut request = crate::apps::InventoryRequest::of_host(home.map(Path::to_path_buf), access);
    request.measure = false;
    if cfg!(any(test, feature = "test-support")) {
        request
            .folders
            .retain(|folder| folder.folder == svalnir_core::app::AppFolder::User);
    }
    crate::rules::app_caches::InstalledIdentifiers::of_inventory(&crate::apps::read_inventory(
        &request,
        &crate::apps::HostSignatures,
        cancel,
        &crate::scan::WallScanClock,
    ))
}

fn add_owner(record: &mut RuleRecord, owner: &OwnerInspection) {
    if record.roots.is_empty() {
        record.roots.push(RootRecord {
            path: owner.scope.path.clone(),
            problem: root_outcome_problem(owner.scope.outcome),
        });
    }
    // A cache rule has its units from the cache inspection; the scope root
    // is a unit only of a rule with no cache inspection.
    if !record.units.is_empty() {
        return;
    }
    let (Some(measured), Some(path)) = (&owner.measured, &owner.scope.path) else {
        return;
    };
    let mut unit: UnitRecord = UnitRecord::new(path);
    unit.layout = Some(owner.layout.layout.clone());
    unit.partial = !measured.complete;
    // The size of the whole cache is not a reclaim figure: the producer
    // removes only a part of it.
    if !owner.whole_cache {
        unit.reclaim = Some(match measured.private_allocated_bytes {
            Some(bytes) => UnitReclaim {
                bytes,
                basis: ReclaimBasis::PrivateAllocated,
            },
            None => UnitReclaim {
                bytes: measured.allocated_bytes,
                basis: ReclaimBasis::AllocatedUpperBound,
            },
        });
    }
    if let GuardOutcome::Refused { reason, .. } = &owner.guard {
        unit.refusals.push((*reason).to_owned());
    }
    record.units.push(unit);
}

fn clear_root(root: &ClearRootEntry) -> RootRecord {
    RootRecord {
        path: root.path.clone(),
        problem: match (&root.path, root.problem) {
            (Some(_), None) => None,
            (_, problem) => Some(problem.unwrap_or("root_not_resolved").to_owned()),
        },
    }
}

/// Inspects the clear rule `id` into `record`: the units that the
/// discovery found and the units that it skipped, each with the evidence of
/// each predicate.
fn add_clear(
    inputs: &SummaryInputs<'_>,
    id: &str,
    record: &mut RuleRecord,
    cancel: &CancellationToken,
) -> Result<(), RuleFailure> {
    let Some((discovery, roots)) =
        super::inspect_clear(inputs.registry, id, inputs.host, inputs.environment, cancel)
    else {
        return Err(RuleFailure {
            code: "inspection_not_available".to_owned(),
            message: "this build has no inspection for this clear rule".to_owned(),
        });
    };
    record.roots = roots.iter().map(clear_root).collect();
    discovery_units(record, &discovery);
    Ok(())
}

fn discovery_units(record: &mut RuleRecord, discovery: &EvictionDiscovery) {
    record.complete = discovery.complete;
    // The units that the discovery skipped, with their reasons and
    // the evidence of each predicate.
    for report in &discovery.roots {
        let (
            Some(root),
            RootResult::Examined {
                skipped,
                skipped_omitted,
                ..
            },
        ) = (&report.path, &report.result)
        else {
            continue;
        };
        if *skipped_omitted > 0 {
            record.complete = false;
        }
        for unit in skipped {
            let path: PathBuf = root.join(unit.relative_entry.to_path_buf());
            record.units.push(UnitRecord {
                layout: unit.layout.clone(),
                refusals: unit
                    .reasons
                    .iter()
                    .map(|reason| super::skip_reason_name(*reason))
                    .collect(),
                eligibility: Some(unit.eligibility.clone()),
                ..UnitRecord::new(&path)
            });
        }
    }
    for candidate in &discovery.candidates {
        let measurement = &candidate.discovered.measurement;
        let path: PathBuf = candidate.candidate.candidate.path.to_path_buf();
        record.units.push(UnitRecord {
            layout: Some(candidate.candidate.layout.clone()),
            reclaim: Some(UnitReclaim {
                bytes: match measurement.estimate.measure {
                    SizeMeasure::PrivateAllocatedBytes => measurement.estimate.bytes,
                    SizeMeasure::AllocatedBytes => measurement.allocated_bytes,
                },
                basis: match measurement.estimate.measure {
                    SizeMeasure::PrivateAllocatedBytes => ReclaimBasis::PrivateAllocated,
                    SizeMeasure::AllocatedBytes => ReclaimBasis::AllocatedUpperBound,
                },
            }),
            shared_bytes: measurement.complete_family_shared_bytes.value(),
            refusals: candidate
                .discovered
                .blockers
                .iter()
                .map(|reason| super::skip_reason_name(*reason))
                .collect(),
            eligibility: Some(candidate.candidate.eligibility.clone()),
            partial: false,
            path,
        });
    }
}

fn generated_record(
    registry: &ReviewedRules,
    rule: &Rule,
    host: &DiscoveryHost,
    environment: &dyn DiscoveryEnvironment,
    cancel: &CancellationToken,
) -> RuleRecord {
    let discovery = registry.inspect_generated(rule, host, environment, cancel);
    let roots = discovery
        .roots
        .iter()
        .map(|root| RootRecord {
            path: root.path.clone(),
            problem: match &root.result {
                RootResult::NotBound(problem) => Some(problem.as_str().to_owned()),
                RootResult::Refused(reason) => Some((*reason).to_owned()),
                RootResult::Examined { .. } => None,
                RootResult::OtherVolume | RootResult::NothingKnown => {
                    Some("not_examined".to_owned())
                }
            },
        })
        .collect();
    let mut record = RuleRecord {
        rule: rule.clone(),
        kind: RuleKind::Evict,
        mode_class: if permits_evict(registry, rule) {
            ModeClass::ManualEviction
        } else {
            ModeClass::InspectionOnly
        },
        lifecycle: lifecycle_text(rule),
        status: InspectionStatus::Inspected,
        roots,
        units: Vec::new(),
        complete: false,
    };
    discovery_units(&mut record, &discovery);
    record
}

#[must_use]
pub fn inspect_xcode(
    registry: &ReviewedRules,
    host: &DiscoveryHost,
    environment: &dyn DiscoveryEnvironment,
    cancel: &CancellationToken,
) -> RuleRecord {
    generated_record(
        registry,
        registry.xcode_derived_data().rule(),
        host,
        environment,
        cancel,
    )
}

#[must_use]
pub fn inspect_temporary(
    registry: &ReviewedRules,
    host: &DiscoveryHost,
    environment: &dyn DiscoveryEnvironment,
    cancel: &CancellationToken,
) -> RuleRecord {
    generated_record(
        registry,
        registry.expired_temporary().rule(),
        host,
        environment,
        cancel,
    )
}

/// Inspects `models.store-inventory` into `record`: each manifest or
/// revision is a row with no reclaim figure, because a model is never a
/// unit of this rule.
fn add_models(inputs: &SummaryInputs<'_>, record: &mut RuleRecord, cancel: &CancellationToken) {
    let inspection =
        super::inspect_models(inputs.registry, inputs.host, inputs.environment, cancel);
    for store in &inspection.stores {
        record.roots.push(RootRecord {
            path: store.path.clone(),
            problem: match &store.outcome {
                StoreOutcome::Refused { reason } => Some((*reason).to_owned()),
                StoreOutcome::Read { .. } | StoreOutcome::Absent => None,
            },
        });
        if let StoreOutcome::Read { entries, .. } = &store.outcome {
            for entry in entries {
                record.units.push(UnitRecord {
                    layout: Some(entry.layout.to_owned()),
                    ..UnitRecord::new(&entry.path)
                });
            }
        }
    }
}

/// The rows of `git.linked-worktree`.
fn add_worktrees(
    inputs: &SummaryInputs<'_>,
    record: &mut RuleRecord,
    cancel: &CancellationToken,
) -> Result<(), RuleFailure> {
    let registry: &ReviewedRules = inputs.registry;
    let roots: ProjectRoots = inputs.project_roots(false)?;
    let inspection =
        super::inspect_worktrees(registry, inputs.config, inputs.host, &roots.roots, cancel);
    record.roots = inspection
        .roots
        .iter()
        .filter_map(search_root_record)
        .collect();
    for repository in &inspection.repositories {
        if repository.truncated {
            record.complete = false;
        }
        for worktree in &repository.worktrees {
            let Some(path) = &worktree.path else {
                continue;
            };
            record.units.push(match repository.refused {
                Some(reason) => UnitRecord::refused(path, reason),
                None => UnitRecord::new(path),
            });
        }
    }
    Ok(())
}

/// Inspects `rule` into `record`.
fn inspect_rule(
    inputs: &SummaryInputs<'_>,
    rule: &Rule,
    record: &mut RuleRecord,
    cancel: &CancellationToken,
) -> Result<(), RuleFailure> {
    let registry: &ReviewedRules = inputs.registry;
    let id: &str = rule.reference.id.as_str();
    if matches!(id, XCODE_DERIVED_DATA_RULE_ID | EXPIRED_TEMPORARY_RULE_ID) {
        let class = record.mode_class;
        *record = generated_record(registry, rule, inputs.host, inputs.environment, cancel);
        record.mode_class = class;
        return Ok(());
    }
    if id == PROJECT_RULE_ID {
        let roots: ProjectRoots = inputs.project_roots(true)?;
        if roots.mise.truncated || matches!(roots.mise.state, MiseState::Refused(_)) {
            record.complete = false;
        }
        let inspection = super::inspect_projects(
            registry,
            inputs.host,
            inputs.config,
            &roots.roots,
            false,
            inputs.environment,
            cancel,
        );
        record.roots = inspection
            .roots
            .iter()
            .filter_map(search_root_record)
            .collect();
        for unit in &inspection.units {
            let mut row: UnitRecord = match &unit.outcome {
                ProjectUnitOutcome::Measured(measurement) => {
                    UnitRecord::measured(&unit.path, measurement)
                }
                ProjectUnitOutcome::Refused { reason } => UnitRecord::refused(&unit.path, reason),
                ProjectUnitOutcome::RepositoryRefused(refusal) => {
                    UnitRecord::refused(&unit.path, refusal.reason.as_str())
                }
                ProjectUnitOutcome::Checked => continue,
            };
            row.layout = Some(unit.layout.to_owned());
            record.units.push(row);
        }
        return Ok(());
    }
    if id == registry.worktrees().rule().reference.id.as_str() {
        return add_worktrees(inputs, record, cancel);
    }
    if id == crate::rules::models::MODEL_STORE_RULE_ID {
        add_models(inputs, record, cancel);
        return Ok(());
    }
    if registry.clear_rule(id).is_some() {
        return add_clear(inputs, id, record, cancel);
    }
    if id == crate::rules::app_caches::APP_CACHE_RULE_ID {
        add_application_caches(inputs, record, cancel);
        return Ok(());
    }
    let producer = registry.producer(id);
    if let Some(cache) = registry.cache(id) {
        add_cache(
            record,
            &cache.inspect(
                inputs.inspection_host(),
                InspectionLimits::default(),
                cancel,
                inputs.environment,
            ),
        );
    } else if producer.is_none() {
        record.status = InspectionStatus::NotAvailable;
        return Ok(());
    }
    if let Some(producer) = producer {
        add_owner(
            record,
            &producer.inspect(
                &inputs.inspection_host(),
                MAX_PRODUCER_EXECUTABLE_BYTES,
                cancel,
                inputs.environment,
            ),
        );
    }
    Ok(())
}

/// Runs the inspection of each rule of the registry, in the sequence of the
/// registry. Read-only.
///
/// # Errors
///
/// Returns [`SummaryCancelled`] when `cancel` is set before the last rule
/// ends; a part of the records is not a result.
pub fn inspect_each_rule(
    inputs: &SummaryInputs<'_>,
    cancel: &CancellationToken,
) -> Result<Vec<RuleRecord>, SummaryCancelled> {
    let mut records: Vec<RuleRecord> = Vec::new();
    for rule in inputs.registry.rules() {
        if cancel.is_cancelled() {
            return Err(SummaryCancelled);
        }
        let mut record: RuleRecord = RuleRecord {
            rule: rule.clone(),
            kind: rule_kind(inputs.registry, rule),
            mode_class: mode_class(inputs.registry, rule, inputs.config),
            lifecycle: lifecycle_text(rule),
            status: InspectionStatus::Inspected,
            roots: Vec::new(),
            units: Vec::new(),
            complete: true,
        };
        if let Err(error) = inspect_rule(inputs, rule, &mut record, cancel) {
            record.status = InspectionStatus::Failed { error };
            record.complete = false;
        }
        if record.units.iter().any(|unit| unit.partial)
            || record.roots.iter().any(|root| {
                root.problem
                    .as_deref()
                    .is_some_and(|problem| problem != "root_absent")
            })
        {
            record.complete = false;
        }
        records.push(record);
    }
    if cancel.is_cancelled() {
        return Err(SummaryCancelled);
    }
    Ok(records)
}

/// The roots of a row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RootSummary {
    /// At least one root was examined or resolved.
    Resolved {
        /// The paths of those roots.
        paths: Vec<LosslessPath>,
    },
    /// No root was examined.
    None {
        /// The stable reason.
        reason: String,
    },
}

/// One row of the summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SummaryRow {
    /// The rule identity.
    pub rule: String,
    /// The rule revision.
    pub revision: String,
    /// The kind of the rule.
    pub kind: RuleKind,
    /// The lifecycle state of each layout.
    pub lifecycle: String,
    /// The mode class.
    pub mode_class: ModeClass,
    /// The status of the inspection.
    pub status: InspectionStatus,
    /// The roots.
    pub root: RootSummary,
    /// The number of units.
    pub units: usize,
    /// The number of units with no refusal.
    pub eligible_units: usize,
    /// The sum of the reclaim figures of the units with no refusal. An
    /// estimate.
    pub reclaim_estimate_bytes: u64,
    /// The number of those units whose figure is the allocated size, an
    /// upper estimate.
    pub upper_bound_units: usize,
    /// The number of units with no reclaim figure.
    pub units_without_figure: usize,
    /// The sum of the shared bytes of the complete clone families of the
    /// units with no refusal. Not a reclaim figure.
    pub shared_bytes: u64,
    /// False when the inspection is not complete.
    pub complete: bool,
}

/// The sum of the rows of one mode class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModeClassTotal {
    /// The mode class.
    pub mode_class: ModeClass,
    /// The number of rules.
    pub rules: usize,
    /// The number of units.
    pub units: usize,
    /// The sum of the reclaim figures. An estimate.
    pub reclaim_estimate_bytes: u64,
    /// The sum of the shared bytes. Not a reclaim figure.
    pub shared_bytes: u64,
}

/// The inspection summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InspectionSummary {
    /// One row for each rule.
    pub rows: Vec<SummaryRow>,
    /// One total for each mode class, in the sequence of [`ModeClass::ALL`].
    pub totals: Vec<ModeClassTotal>,
    /// The label of each sum: `estimate`.
    pub estimate_label: &'static str,
}

fn root_summary(record: &RuleRecord) -> RootSummary {
    let paths: Vec<LosslessPath> = record
        .roots
        .iter()
        .filter(|root| root.problem.is_none())
        .filter_map(|root| root.path.as_deref())
        .filter_map(|path| LosslessPath::from_path(path).ok())
        .collect();
    if !paths.is_empty() {
        return RootSummary::Resolved { paths };
    }
    let reason: String = match &record.status {
        InspectionStatus::Failed { error } => error.code.clone(),
        InspectionStatus::NotAvailable => "inspection_not_available".to_owned(),
        InspectionStatus::Inspected => record
            .roots
            .iter()
            .find_map(|root| root.problem.clone())
            .unwrap_or_else(|| "no_root".to_owned()),
    };
    RootSummary::None { reason }
}

/// The row of one record.
#[must_use]
pub fn summary_row(record: &RuleRecord) -> SummaryRow {
    let eligible: Vec<&UnitRecord> = record
        .units
        .iter()
        .filter(|unit| unit.is_eligible())
        .collect();
    let sum = |bytes: &mut u64, value: Option<Bytes>| {
        *bytes = bytes.saturating_add(value.map_or(0, Bytes::get));
    };
    let mut reclaim: u64 = 0;
    let mut shared: u64 = 0;
    for unit in &eligible {
        sum(&mut reclaim, unit.reclaim.map(|figure| figure.bytes));
        sum(&mut shared, unit.shared_bytes);
    }
    SummaryRow {
        rule: record.rule.reference.id.as_str().to_owned(),
        revision: record.rule.reference.revision.as_str().to_owned(),
        kind: record.kind,
        lifecycle: record.lifecycle.clone(),
        mode_class: record.mode_class,
        status: record.status.clone(),
        root: root_summary(record),
        units: record.units.len(),
        eligible_units: eligible.len(),
        reclaim_estimate_bytes: reclaim,
        upper_bound_units: eligible
            .iter()
            .filter(|unit| {
                unit.reclaim
                    .is_some_and(|figure| figure.basis == ReclaimBasis::AllocatedUpperBound)
            })
            .count(),
        units_without_figure: record
            .units
            .iter()
            .filter(|unit| unit.reclaim.is_none())
            .count(),
        shared_bytes: shared,
        complete: record.complete,
    }
}

/// The summary of `records`: one row for each record, and one total for
/// each mode class.
#[must_use]
pub fn summarize(records: &[RuleRecord]) -> InspectionSummary {
    let rows: Vec<SummaryRow> = records.iter().map(summary_row).collect();
    let totals: Vec<ModeClassTotal> = ModeClass::ALL
        .iter()
        .map(|class| {
            let members = rows.iter().filter(|row| row.mode_class == *class);
            members.fold(
                ModeClassTotal {
                    mode_class: *class,
                    rules: 0,
                    units: 0,
                    reclaim_estimate_bytes: 0,
                    shared_bytes: 0,
                },
                |mut total, row| {
                    total.rules += 1;
                    total.units = total.units.saturating_add(row.units);
                    total.reclaim_estimate_bytes = total
                        .reclaim_estimate_bytes
                        .saturating_add(row.reclaim_estimate_bytes);
                    total.shared_bytes = total.shared_bytes.saturating_add(row.shared_bytes);
                    total
                },
            )
        })
        .collect();
    InspectionSummary {
        rows,
        totals,
        estimate_label: "estimate",
    }
}

#[cfg(test)]
#[path = "summary_tests.rs"]
mod tests;
