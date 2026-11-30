//! `svalnir clean explain PATH`: which rule claims a path and why
//! (`docs/CLEANUP_RULES.md` section 13, "Explanation of a path").
//!
//! The explanation reads the records of [`super::summary::inspect_each_rule`]
//! and the protections of the host and of the configuration. It is
//! read-only, and it has no process argument: a reason is a stable name.

use std::path::{Component, Path, PathBuf};

use serde::Serialize;
use svalnir_core::config::{ConfigPath, ValidatedConfig};
use svalnir_core::file::LosslessPath;
use svalnir_core::policy::ProtectionFact;
use svalnir_core::rule::{EligibilityPredicate, Fact, RuleMode};

use super::summary::{RuleKind, RuleRecord, UnitReclaim, UnitRecord};
use crate::protection::ProtectedLocations;

/// How a claimed path relates to its unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimRelation {
    /// The path is the unit.
    Unit,
    /// The path is in the unit.
    InsideUnit,
}

/// One eligibility predicate of `docs/CLEANUP_RULES.md` section 6 with its
/// result and its stable reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PredicateResult {
    /// The number of the predicate, 1 to 10.
    pub number: u8,
    /// The name of the predicate.
    pub predicate: EligibilityPredicate,
    /// The three-valued result.
    pub result: Fact,
    /// The stable reason of the result.
    pub reason: String,
}

/// One mode of the rule, and whether the lifecycle state of the layout of
/// the unit permits it now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModeResult {
    /// The mode.
    pub mode: RuleMode,
    /// Whether the lifecycle state permits it now.
    pub permitted: bool,
}

/// One rule that claims the path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Claim {
    /// The rule identity.
    pub rule: String,
    /// The rule revision.
    pub revision: String,
    /// The kind of the rule.
    pub kind: RuleKind,
    /// The lifecycle state of each layout of the rule.
    pub lifecycle: String,
    /// The layout of the unit, when the inspection gives it.
    pub layout: Option<String>,
    /// The unit.
    pub unit: LosslessPath,
    /// How the path relates to the unit.
    pub relation: ClaimRelation,
    /// The reclaim figure of the unit, when it has one. An estimate.
    pub reclaim: Option<UnitReclaim>,
    /// The ten predicates, in their sequence.
    pub predicates: Vec<PredicateResult>,
    /// The reasons of the unit that no predicate names.
    pub other_reasons: Vec<String>,
    /// Each mode of the rule, with its state now.
    pub modes: Vec<ModeResult>,
}

/// The scope of a protection of the configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionScope {
    /// `[protections].excluded_paths`: manual and automatic actions.
    ManualAndAutomatic,
    /// `[disk_guard.exclusions].paths`: automatic disk-guard work.
    Automatic,
}

/// How a protection of the configuration applies to the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionRelation {
    /// The protection is the path or a directory that contains it.
    Covers,
    /// The path contains the protected path, so a removal of the path
    /// would remove it.
    ContainsProtected,
}

/// One protection of the configuration that applies to the path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfiguredProtection {
    /// The path as the configuration gives it.
    pub path: String,
    /// The scope.
    pub scope: ProtectionScope,
    /// How it applies.
    pub relation: ProtectionRelation,
}

/// The protections that apply to the path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PathProtection {
    /// The result of the catalog of protected file locations:
    /// `not_protected`, `protected`, or `unknown`.
    pub catalog: &'static str,
    /// The protections of the configuration.
    pub configuration: Vec<ConfiguredProtection>,
}

/// The explanation of one path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PathExplanation {
    /// The path, with its symbolic links resolved.
    pub path: LosslessPath,
    /// Each rule that claims the path. Empty when no rule claims it.
    pub claims: Vec<Claim>,
    /// The number of units of the inspection below the path, when no rule
    /// claims the path itself.
    pub units_below: usize,
    /// The protections.
    pub protection: PathProtection,
    /// The rules whose inspection failed, so they can claim the path and
    /// the explanation does not show it.
    pub rules_not_inspected: Vec<String>,
}

const fn catalog_name(fact: ProtectionFact) -> &'static str {
    match fact {
        ProtectionFact::NotProtected => "not_protected",
        ProtectionFact::Protected => "protected",
        ProtectionFact::Unknown => "unknown",
    }
}

/// The components of `path`, with ASCII case folded, as the default APFS
/// volume compares names.
fn folded(path: &Path) -> Vec<String> {
    path.components()
        .filter(|component| !matches!(component, Component::CurDir))
        .map(|component| component.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect()
}

/// Whether `inner` is `outer` or below it.
fn is_within(inner: &Path, outer: &Path) -> bool {
    folded(inner).starts_with(&folded(outer))
}

/// The predicate that a stable reason of a refusal names, or `None` for a
/// reason that the table does not have.
#[must_use]
pub fn reason_predicate(reason: &str) -> Option<EligibilityPredicate> {
    use EligibilityPredicate as P;
    Some(match reason {
        "unsupported_layout"
        | "record_invalid"
        | "unit_layout_changed"
        | "project_marker_missing"
        | "owner_scope_unmarked"
        | "clear_root_unmarked"
        | "index_not_valid" => P::RuleSupportsLayout,
        "record_mismatch" | "wrong_owner" | "shared_ownership" | "identity_changed"
        | "vanished" | "unit_owner" | "root_owner" | "unit_absent" | "repository_changed" => {
            P::IdentityMatches
        }
        "root_protected"
        | "root_protection_unknown"
        | "unit_protected"
        | "unit_protection_unknown"
        | "root_contains_home"
        | "root_not_local"
        | "root_locality_unknown"
        | "root_ancestor_writable"
        | "root_in_project"
        | "configuration_in_work_tree"
        | "configuration_in_work_tree_unknown"
        | "root_not_examined" => P::WithinAuthorizedScope,
        "not_regenerable"
        | "regenerability_unknown"
        | "source_not_local"
        | "nested_repository"
        | "tracked_files"
        | "not_ignored"
        | "no_repository"
        | "version_control_unknown"
        | "repository_between_project_and_unit"
        | "git_not_available"
        | "git_head_missing"
        | "git_head_not_readable" => P::Regenerable,
        "retention_not_elapsed"
        | "age_unknown"
        | "future_timestamp"
        | "recent_activity"
        | "evidence_expired" => P::AgeAndInactivity,
        "active_producer"
        | "producer_active"
        | "activity_unknown"
        | "not_sealed"
        | "modified_after_seal"
        | "symbolic_link"
        | "unsupported_object"
        | "mount_crossing"
        | "unit_in_use"
        | "unit_use_unknown"
        | "agent_running"
        | "project_busy"
        | "build_process_above_project"
        | "owner_guard_refused"
        | "paseo_timeout"
        | "paseo_failed"
        | "paseo_output_not_array"
        | "transcripts_not_readable"
        | "unit_device"
        | "unit_path_not_plain"
        | "unit_not_directory"
        | "no_inventory" => P::ProtocolsValid,
        "protected_data"
        | "exclusion_overlap"
        | "protected_child"
        | "unit_excluded"
        | "root_excluded"
        | "root_overlaps_excluded"
        | "exclusion_not_resolved" => P::NoExclusionOverlap,
        "hard_linked"
        | "measurement_incomplete"
        | "measurement_stale"
        | "measurement_expired"
        | "over_candidate_ceiling"
        | "overlaps_unit"
        | "unit_in_project" => P::UnitAndChargeKnown,
        "access_denied" | "unit_not_readable" | "root_not_readable" => P::ResourcesAvailable,
        _ => return None,
    })
}

const ORDER: [EligibilityPredicate; 10] = [
    EligibilityPredicate::RuleSupportsLayout,
    EligibilityPredicate::IdentityMatches,
    EligibilityPredicate::WithinAuthorizedScope,
    EligibilityPredicate::Regenerable,
    EligibilityPredicate::AgeAndInactivity,
    EligibilityPredicate::ProtocolsValid,
    EligibilityPredicate::NoExclusionOverlap,
    EligibilityPredicate::UnitAndChargeKnown,
    EligibilityPredicate::ResourcesAvailable,
    EligibilityPredicate::FreshCheck,
];

fn number(predicate: EligibilityPredicate) -> u8 {
    ORDER
        .iter()
        .position(|known| *known == predicate)
        .and_then(|index| u8::try_from(index + 1).ok())
        .unwrap_or(0)
}

/// The result of a predicate that a reason does not satisfy: `unknown` for
/// a reason that names an unknown, else `not_satisfied`.
fn refused_fact(reason: &str) -> Fact {
    if reason.ends_with("_unknown") || reason == "unit_use_unknown" {
        Fact::Unknown
    } else {
        Fact::NotSatisfied
    }
}

/// The ten predicates of `unit`, and the reasons that no predicate names.
fn predicates(
    unit: &UnitRecord,
    catalog: ProtectionFact,
    configured: Option<bool>,
) -> (Vec<PredicateResult>, Vec<String>) {
    let mut results: Vec<PredicateResult> = ORDER
        .iter()
        .map(|predicate| PredicateResult {
            number: number(*predicate),
            predicate: *predicate,
            result: Fact::Unknown,
            reason: "not_evaluated_by_inspection".to_owned(),
        })
        .collect();
    let mut set = |predicate: EligibilityPredicate, result: Fact, reason: &str| {
        if let Some(entry) = results
            .iter_mut()
            .find(|entry| entry.predicate == predicate)
        {
            entry.result = result;
            reason.clone_into(&mut entry.reason);
        }
    };
    if let Some(eligibility) = &unit.eligibility {
        // A unit of a discovery has the evidence of each predicate.
        for (predicate, fact) in eligibility.facts() {
            let reason: &str = if fact.is_satisfied() {
                "established"
            } else {
                "not_established"
            };
            set(predicate, fact.clone(), reason);
        }
    } else {
        // A unit of an inspection: the layout matched, the catalog and the
        // configuration give predicates 3 and 7, and the measurement gives
        // predicate 8. Admission and the check before each step give
        // predicates 9 and 10.
        set(
            EligibilityPredicate::RuleSupportsLayout,
            Fact::Satisfied,
            "layout_matched",
        );
        let (scope, scope_reason): (Fact, &str) = match catalog {
            ProtectionFact::NotProtected => (Fact::Satisfied, "not_protected"),
            ProtectionFact::Protected => (Fact::NotSatisfied, "unit_protected"),
            ProtectionFact::Unknown => (Fact::Unknown, "unit_protection_unknown"),
        };
        set(
            EligibilityPredicate::WithinAuthorizedScope,
            scope,
            scope_reason,
        );
        let (exclusion, exclusion_reason): (Fact, &str) = match (catalog, configured) {
            (ProtectionFact::Protected, _) | (_, Some(true)) => {
                (Fact::NotSatisfied, "exclusion_overlap")
            }
            (ProtectionFact::Unknown, _) => (Fact::Unknown, "unit_protection_unknown"),
            (ProtectionFact::NotProtected, None) => (Fact::Unknown, "exclusion_not_resolved"),
            (ProtectionFact::NotProtected, Some(false)) => (Fact::Satisfied, "no_exclusion"),
        };
        set(
            EligibilityPredicate::NoExclusionOverlap,
            exclusion,
            exclusion_reason,
        );
        let (measured, measured_reason): (Fact, &str) = match (&unit.reclaim, unit.partial) {
            (Some(_), false) => (Fact::Satisfied, "measured"),
            (Some(_), true) => (Fact::Unknown, "measurement_partial"),
            (None, _) => (Fact::Unknown, "not_measured"),
        };
        set(
            EligibilityPredicate::UnitAndChargeKnown,
            measured,
            measured_reason,
        );
        set(
            EligibilityPredicate::ResourcesAvailable,
            Fact::Unknown,
            "checked_at_admission",
        );
        set(
            EligibilityPredicate::FreshCheck,
            Fact::Unknown,
            "checked_before_each_step",
        );
    }
    let mut other: Vec<String> = Vec::new();
    for reason in &unit.refusals {
        match reason_predicate(reason) {
            Some(predicate) => set(predicate, refused_fact(reason), reason),
            None => other.push(reason.clone()),
        }
    }
    (results, other)
}

/// Whether a path exclusion of `config` starts from the home directory.
fn has_home_relative(config: &ValidatedConfig) -> bool {
    config
        .protections()
        .excluded_paths
        .iter()
        .chain(&config.disk_guard().exclusions.paths)
        .any(|path| path.base() == svalnir_core::config::PathBase::Home)
}

/// The protections of the configuration that apply to `path`.
fn configured_protections(
    path: &Path,
    config: &ValidatedConfig,
    home: Option<&Path>,
) -> Vec<ConfiguredProtection> {
    let lists: [(&[ConfigPath], ProtectionScope); 2] = [
        (
            &config.protections().excluded_paths,
            ProtectionScope::ManualAndAutomatic,
        ),
        (
            &config.disk_guard().exclusions.paths,
            ProtectionScope::Automatic,
        ),
    ];
    let mut found: Vec<ConfiguredProtection> = Vec::new();
    for (paths, scope) in lists {
        for configured in paths {
            let Some(expanded) = home.and_then(|home| configured.expand(home).ok()) else {
                continue;
            };
            let relation: Option<ProtectionRelation> = if is_within(path, &expanded) {
                Some(ProtectionRelation::Covers)
            } else if is_within(&expanded, path) {
                Some(ProtectionRelation::ContainsProtected)
            } else {
                None
            };
            if let Some(relation) = relation {
                found.push(ConfiguredProtection {
                    path: configured.to_string(),
                    scope,
                    relation,
                });
            }
        }
    }
    found
}

fn modes(record: &RuleRecord, layout: Option<&str>) -> Vec<ModeResult> {
    record
        .rule
        .modes
        .iter()
        .map(|mode| ModeResult {
            mode: mode.clone(),
            permitted: record
                .rule
                .layouts
                .iter()
                .filter(|support| layout.is_none_or(|layout| support.layout == layout))
                .any(|support| support.permits(mode)),
        })
        .collect()
}

/// The explanation of `given`, which has its symbolic links resolved, from
/// the inspection `records`.
#[must_use]
pub fn explain(
    given: LosslessPath,
    records: &[RuleRecord],
    locations: &ProtectedLocations,
    config: &ValidatedConfig,
) -> PathExplanation {
    let owned: PathBuf = given.to_path_buf();
    let path: &Path = &owned;
    let mut claims: Vec<Claim> = Vec::new();
    let mut units_below: usize = 0;
    let mut rules_not_inspected: Vec<String> = Vec::new();
    for record in records {
        if matches!(
            record.status,
            super::summary::InspectionStatus::Failed { .. }
        ) {
            rules_not_inspected.push(record.rule.reference.id.as_str().to_owned());
        }
        for unit in &record.units {
            // The unit with its symbolic links resolved, as the path has
            // them.
            let resolved_unit: PathBuf =
                std::fs::canonicalize(&unit.path).unwrap_or_else(|_| unit.path.clone());
            let relation: Option<ClaimRelation> =
                if folded(path) == folded(&unit.path) || folded(path) == folded(&resolved_unit) {
                    Some(ClaimRelation::Unit)
                } else if is_within(path, &unit.path) || is_within(path, &resolved_unit) {
                    Some(ClaimRelation::InsideUnit)
                } else {
                    if is_within(&unit.path, path) {
                        units_below += 1;
                    }
                    None
                };
            let Some(relation) = relation else {
                continue;
            };
            let catalog: ProtectionFact = locations.of_text(&unit.path);
            // `None`: a path of the configuration cannot be resolved, so
            // the overlap is not known.
            let configured: Option<bool> = (locations.home_directory().is_some()
                || !has_home_relative(config))
            .then(|| {
                !configured_protections(&unit.path, config, locations.home_directory()).is_empty()
            });
            let (predicates, other_reasons) = predicates(unit, catalog, configured);
            let Ok(unit_path) = LosslessPath::from_path(&unit.path) else {
                continue;
            };
            claims.push(Claim {
                rule: record.rule.reference.id.as_str().to_owned(),
                revision: record.rule.reference.revision.as_str().to_owned(),
                kind: record.kind,
                lifecycle: record.lifecycle.clone(),
                layout: unit.layout.clone(),
                unit: unit_path,
                relation,
                reclaim: unit.reclaim,
                predicates,
                other_reasons,
                modes: modes(record, unit.layout.as_deref()),
            });
        }
    }
    if !claims.is_empty() {
        units_below = 0;
    }
    PathExplanation {
        path: given,
        claims,
        units_below,
        protection: PathProtection {
            catalog: catalog_name(locations.of_text(path)),
            configuration: configured_protections(path, config, locations.home_directory()),
        },
        rules_not_inspected,
    }
}

/// The path of `path` with its symbolic links resolved, or `None` when it
/// does not exist.
#[must_use]
pub fn resolved(path: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(path).ok()
}

#[cfg(test)]
#[path = "explain_tests.rs"]
mod tests;
