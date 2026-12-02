//! The selection presets of a manual eviction of more than one rule
//! (`clean plan --mode evict --profile NAME` with no `--rule`), and the
//! selection to a free-space target (`--until-available SIZE`).
//!
//! `docs/INTERFACES.md` section 4 owns the presets and the options, and
//! `docs/ACTION_CONTRACTS.md` section 7 the plan of more than one rule. A
//! preset only filters: it selects candidates by their class of regret
//! (`docs/CLEANUP_RULES.md` section 13) and cannot add a candidate, enable a
//! rule, remove a protection, or grant authority. Each target of the plan
//! keeps the admission of its own rule.

use svalnir_core::action::WorkCharge;
use svalnir_core::id::{RuleId, VolumeId};
use svalnir_core::plan::{
    CleanupEntry, CleanupLimits, CleanupRequest, ModeSelection, PlanContext, PlanOutcome,
    build_cleanup_plan,
};
use svalnir_core::quantity::{Bytes, EntryCount};
use svalnir_core::rule::regret::RegretClass;
use svalnir_core::rule::{Rule, RuleMode, RuleRefusal, RuleRegistry as _};

use super::{
    EXECUTION_DEADLINE, EvictDiscovery, ManualPlanError, ManualPlanInputs, RuleSelectionError,
    VERIFICATION_WINDOW, evict_rule,
};
use crate::rules::regret::ordered;
use crate::rules::{
    DiscoveryEnvironment, DiscoveryHost, DiscoveryLimits, EvictionCandidate, EvictionDiscovery,
    EvictionRequest, ReviewedRules, XCODE_DERIVED_DATA_RULE_ID,
};
use crate::scan::CancellationToken;

/// One selection preset of this build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CleanupProfile {
    /// The name, for example `low-regret`.
    pub name: &'static str,
    /// The rules whose discovery the preset runs. `None`: each rule of the
    /// registry with the manual eviction mode.
    pub rules: Option<&'static [&'static str]>,
    /// The classes of regret that the preset selects.
    pub classes: &'static [RegretClass],
    /// The newest checkouts of a repository that the preset keeps
    /// (`docs/CLEANUP_RULES.md` section 13, "Checkout rank"). `None` uses
    /// no rank.
    pub keep_newest_checkouts: Option<u32>,
}

/// The rules of the `developer` preset.
const DEVELOPER_RULES: &[&str] = &[XCODE_DERIVED_DATA_RULE_ID];

/// The presets of this build (`docs/INTERFACES.md` section 4, row
/// `--profile`).
pub const PROFILES: [CleanupProfile; 3] = [
    CleanupProfile {
        name: "developer",
        rules: Some(DEVELOPER_RULES),
        classes: &RegretClass::ALL,
        keep_newest_checkouts: None,
    },
    CleanupProfile {
        name: "low-regret",
        rules: None,
        classes: &[
            RegretClass::NothingToRedo,
            RegretClass::Orphan,
            RegretClass::Quiet,
        ],
        keep_newest_checkouts: Some(1),
    },
    CleanupProfile {
        name: "rebuildable",
        rules: None,
        classes: &[
            RegretClass::NothingToRedo,
            RegretClass::Orphan,
            RegretClass::Quiet,
            RegretClass::Rebuild,
        ],
        keep_newest_checkouts: None,
    },
];

/// The preset with the name `name`.
#[must_use]
pub fn profile(name: &str) -> Option<&'static CleanupProfile> {
    PROFILES.iter().find(|profile| profile.name == name)
}

/// One rule of a preset, and whether a plan can have it.
#[derive(Debug, Clone)]
pub struct ProfileRule<'a> {
    /// The rule identity.
    pub id: String,
    /// The rule, or why the request cannot plan it: the checks of
    /// [`evict_rule`], with the consent of the request to a clear rule.
    pub rule: Result<&'a Rule, RuleSelectionError>,
}

/// The rules of `profile` in the sequence of the registry (or of the
/// preset), each with its result. Reads nothing.
#[must_use]
pub fn profile_rules<'a>(
    registry: &'a ReviewedRules,
    profile: &CleanupProfile,
    include_clear: bool,
) -> Vec<ProfileRule<'a>> {
    let ids: Vec<String> = match profile.rules {
        Some(ids) => ids.iter().map(|id| (*id).to_owned()).collect(),
        None => registry
            .rules()
            .into_iter()
            .filter(|rule| rule.modes.contains(&RuleMode::ManualEviction))
            .map(|rule| rule.reference.id.as_str().to_owned())
            .collect(),
    };
    ids.into_iter()
        .map(|id| {
            let rule = evict_rule(registry, &id, include_clear);
            ProfileRule { id, rule }
        })
        .collect()
}

/// The discovery of each rule of `rules` for a manual eviction, in one
/// request: the registry resolves the overlaps of the rules
/// (`docs/CLEANUP_RULES.md` section 8), so one path is a candidate of one
/// rule. A cancelled discovery has a part of the candidates, and a client
/// makes no plan from a part.
#[must_use]
pub fn discover_rules(
    registry: &ReviewedRules,
    rules: &[&Rule],
    host: &DiscoveryHost,
    environment: &dyn DiscoveryEnvironment,
    options: &EvictDiscovery<'_>,
    cancel: &CancellationToken,
) -> EvictionDiscovery {
    let sources = super::ProjectSources::new(options.config, host.locations.home_directory());
    let head = crate::rules::projects::GitHeadActivity::new(sources.git());
    let request = options
        .roots
        .map(|roots| crate::rules::projects::ProjectRequest {
            roots,
            git: sources.git(),
            recency: sources.recency(&head),
            layouts: &options.config.cleanup().projects.layouts,
            include_active: options.include_active,
            allow_unmarked: options.allow_unmarked,
            keep_newest_checkouts: options.keep_newest_checkouts,
            limits: crate::rules::projects::ProjectLimits::default(),
        });
    let ids: Vec<RuleId> = rules.iter().map(|rule| rule.reference.id.clone()).collect();
    registry.discover_for_eviction(
        &EvictionRequest {
            host,
            purpose: &RuleMode::ManualEviction,
            rules: Some(&ids),
            volumes: None,
            known: None,
            limits: DiscoveryLimits::default(),
            cancel,
            projects: request.as_ref(),
        },
        environment,
    )
}

/// A free-space target of a request (`--until-available SIZE`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreeSpaceTarget {
    /// The available capacity that the user asks for.
    pub target: Bytes,
    /// The available capacity now.
    pub available: Bytes,
    /// The volume of the target. Only a candidate on it counts.
    pub volume: VolumeId,
}

impl FreeSpaceTarget {
    /// The capacity that the selection must add: the target minus the
    /// available capacity now, or zero.
    #[must_use]
    pub fn needed(&self) -> Bytes {
        Bytes::new(self.target.get().saturating_sub(self.available.get()))
    }
}

/// The result of the selection to a free-space target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetOutcome {
    /// The request.
    pub target: FreeSpaceTarget,
    /// The capacity that the selection had to add.
    pub needed: Bytes,
    /// The sum of the reclaim estimates of the selected eligible
    /// candidates. An estimate, not a promise of a capacity change.
    pub selected_estimate: Bytes,
    /// Whether the sum reaches `needed`.
    pub reached: bool,
}

/// The candidates of a discovery, in the order of regret, as a preset and a
/// target select them.
#[derive(Debug, Clone, Default)]
pub struct ProfileSelection {
    /// The candidates for the plan builder, in the order of regret: each
    /// candidate of a class of the preset that `--min-size` and the target
    /// do not leave out. A candidate that is not eligible stays here, so
    /// the plan builder names its reason.
    pub selected: Vec<(RegretClass, EvictionCandidate)>,
    /// The candidates of a class that the preset does not select.
    pub not_in_profile: Vec<(RegretClass, EvictionCandidate)>,
    /// The candidates whose estimate is smaller than `--min-size`.
    pub below_minimum: Vec<(RegretClass, EvictionCandidate)>,
    /// The eligible candidates after the target was reached.
    pub beyond_target: Vec<(RegretClass, EvictionCandidate)>,
    /// The candidates on a volume that is not the volume of the target.
    pub other_volume: Vec<(RegretClass, EvictionCandidate)>,
    /// The result of the target, when the request has one.
    pub target: Option<TargetOutcome>,
}

/// Selects the candidates of `profile` in the order of regret. With
/// `target`, the eligible candidates are taken in that order until the sum
/// of their reclaim estimates reaches the capacity that the target needs;
/// the later eligible candidates are in `beyond_target`. A target that the
/// candidates cannot reach selects each of them, and the outcome says so.
#[must_use]
pub fn select_for_profile(
    registry: &ReviewedRules,
    profile: &CleanupProfile,
    candidates: Vec<EvictionCandidate>,
    min_size: Option<Bytes>,
    target: Option<FreeSpaceTarget>,
) -> ProfileSelection {
    let mut selection = ProfileSelection::default();
    let needed: Option<Bytes> = target.as_ref().map(FreeSpaceTarget::needed);
    let mut sum: u64 = 0;
    for (class, candidate) in ordered(registry, candidates) {
        let estimate: Bytes = candidate.discovered.measurement.estimate.bytes;
        if !profile.classes.contains(&class) {
            selection.not_in_profile.push((class, candidate));
        } else if min_size.is_some_and(|minimum| estimate < minimum) {
            selection.below_minimum.push((class, candidate));
        } else if target
            .as_ref()
            .is_some_and(|target| candidate.candidate.candidate.volume_id != target.volume)
        {
            selection.other_volume.push((class, candidate));
        } else if !candidate.candidate.eligibility.is_eligible() {
            selection.selected.push((class, candidate));
        } else if needed.is_some_and(|needed| sum >= needed.get()) {
            selection.beyond_target.push((class, candidate));
        } else {
            sum = sum.saturating_add(estimate.get());
            selection.selected.push((class, candidate));
        }
    }
    selection.target = target.zip(needed).map(|(target, needed)| TargetOutcome {
        target,
        needed,
        selected_estimate: Bytes::new(sum),
        reached: sum >= needed.get(),
    });
    selection
}

/// Sets the target outcome of `selection` from the plan of `outcome`: the
/// sum of the reclaim estimates of the targets of the plan, and whether it
/// reaches the capacity that the target needs. The plan builder can leave
/// a selected candidate out (a ceiling of a rule, an overlap, a check), so
/// the sum of the selection alone can be larger than the sum of the plan.
/// A target with no estimate adds nothing.
pub fn confirm_target(selection: &mut ProfileSelection, outcome: &PlanOutcome) {
    let Some(target) = selection.target.as_mut() else {
        return;
    };
    let sum: u64 = outcome.plan.as_ref().map_or(0, |_| {
        outcome
            .preview
            .targets
            .iter()
            .filter_map(|preview| preview.estimate.estimated_reclaimable_bytes)
            .fold(0_u64, |sum, bytes| sum.saturating_add(bytes.get()))
    });
    target.selected_estimate = Bytes::new(sum);
    target.reached = sum >= target.needed.get();
}

/// The limits of a plan of `rules`: the plan ceiling is the sum of the pass
/// ceilings of the rules, and the batch ceiling the largest pass ceiling.
/// The plan builder still bounds the targets of each rule by its own pass.
fn limits_of(rules: &[&Rule]) -> CleanupLimits {
    let mut plan: WorkCharge = WorkCharge::ZERO;
    let mut batch: WorkCharge = WorkCharge::new(Bytes::new(1), EntryCount::new(1));
    for rule in rules {
        let pass: WorkCharge = rule.budget.per_pass;
        plan = plan.checked_add(pass).unwrap_or(plan);
        batch = WorkCharge::new(
            batch.work_bytes.max(pass.work_bytes),
            batch.items.max(pass.items),
        );
    }
    CleanupLimits {
        plan,
        batch,
        execution_deadline: EXECUTION_DEADLINE,
        verification_window: VERIFICATION_WINDOW,
    }
}

/// The plan of `entries` for a manual eviction under each rule of `rules`
/// (`docs/ACTION_CONTRACTS.md` section 7, "Plan of more than one rule").
///
/// # Errors
///
/// Returns the error of the plan builder.
pub fn build_rules_plan(
    registry: &ReviewedRules,
    rules: &[&Rule],
    entries: &[CleanupEntry],
    inputs: &ManualPlanInputs<'_>,
) -> Result<PlanOutcome, ManualPlanError> {
    let context: PlanContext<'_> = inputs.context()?;
    let lookups: Vec<Result<&Rule, RuleRefusal>> = rules
        .iter()
        .map(|rule| registry.lookup(&rule.reference))
        .collect();
    let request = CleanupRequest {
        mode: ModeSelection::EvictRules { rules: &lookups },
        entries,
        preset: None,
        limits: limits_of(rules),
    };
    build_cleanup_plan(&context, &request).map_err(ManualPlanError::Build)
}
