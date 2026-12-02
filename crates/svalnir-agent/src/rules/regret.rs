//! The facts of the order of regret that the registry gives
//! (`docs/CLEANUP_RULES.md` section 13, "Order of regret").
//!
//! The rule declaration type has no field for the regeneration of a rule,
//! so this module gives it from the kind of the rule. The class itself is
//! the pure function [`svalnir_core::rule::regret::regret_class`].

use svalnir_core::action::OwnerOperationKind;
use svalnir_core::file::LosslessPath;
use svalnir_core::rule::regret::{
    ProjectFact, Regeneration, RegretClass, RegretFacts, RegretKey, regret_class,
};

use super::eviction::EvictionCandidate;
use super::registry::ReviewedRules;
use super::{EXPIRED_TEMPORARY_RULE_ID, XCODE_DERIVED_DATA_RULE_ID, XCODE_ORPHAN_LAYOUT};

/// The rules whose data a tool builds again (the row `rebuild` of the
/// table of `docs/CLEANUP_RULES.md` section 13).
const REBUILD_RULES: [&str; 6] = [
    XCODE_DERIVED_DATA_RULE_ID,
    super::projects::PROJECT_RULE_ID,
    super::caches::GO_BUILD_CACHE_RULE_ID,
    super::clear::DENO_GEN_RULE_ID,
    super::clear::ZIG_GLOBAL_CACHE_RULE_ID,
    super::owner_tools::CONTAINER_RULE_ID,
];

/// The regeneration of the rule `id` in this build.
#[must_use]
pub fn regeneration(registry: &ReviewedRules, id: &str) -> Regeneration {
    if id == EXPIRED_TEMPORARY_RULE_ID {
        return Regeneration::NothingToRedo;
    }
    if REBUILD_RULES.contains(&id) {
        return Regeneration::Rebuild;
    }
    if let Some(producer) = registry.producer(id) {
        return match producer.spec().kind {
            OwnerOperationKind::Prune => Regeneration::NothingToRedo,
            OwnerOperationKind::Clear => Regeneration::Download,
        };
    }
    if registry.clear_rule(id).is_some() || registry.cache(id).is_some() {
        return Regeneration::Download;
    }
    Regeneration::Unknown
}

/// The project fact of a unit of the rule `id` with the layout `layout`,
/// when the rule gave the state of the project as `project`: the orphan
/// layout of `xcode.inactive-derived-data` is an orphan.
#[must_use]
pub fn project_fact(id: &str, layout: &str, project: ProjectFact) -> ProjectFact {
    if id == XCODE_DERIVED_DATA_RULE_ID && layout == XCODE_ORPHAN_LAYOUT {
        ProjectFact::Orphan
    } else {
        project
    }
}

/// The class of `candidate`.
#[must_use]
pub fn candidate_class(registry: &ReviewedRules, candidate: &EvictionCandidate) -> RegretClass {
    let record = &candidate.candidate;
    let id: &str = record.rule.id.as_str();
    regret_class(&RegretFacts {
        regeneration: regeneration(registry, id),
        project: project_fact(id, &record.layout, candidate.discovered.project),
    })
}

/// The key of `candidate` with the class `class` in the order of regret.
#[must_use]
pub fn candidate_key(candidate: &EvictionCandidate, class: RegretClass) -> RegretKey<'_> {
    let record = &candidate.candidate;
    let path: &LosslessPath = &record.candidate.path;
    RegretKey {
        class,
        reclaim: Some(candidate.discovered.measurement.estimate.bytes),
        rule: &record.rule.id,
        path,
    }
}

/// `candidates` with their classes, in the order of regret.
#[must_use]
pub fn ordered(
    registry: &ReviewedRules,
    candidates: Vec<EvictionCandidate>,
) -> Vec<(RegretClass, EvictionCandidate)> {
    let mut classed: Vec<(RegretClass, EvictionCandidate)> = candidates
        .into_iter()
        .map(|candidate| (candidate_class(registry, &candidate), candidate))
        .collect();
    classed.sort_by(|(left_class, left), (right_class, right)| {
        candidate_key(left, *left_class).cmp(&candidate_key(right, *right_class))
    });
    classed
}

#[cfg(test)]
mod tests {
    use svalnir_core::rule::regret::{ProjectFact, Regeneration};

    use super::{project_fact, regeneration};
    use crate::rules::ReviewedRules;

    #[test]
    fn each_kind_of_rule_has_the_regeneration_of_the_table() {
        let registry = ReviewedRules::new().unwrap();
        let expected: [(&str, Regeneration); 12] = [
            ("svalnir.expired-temporary", Regeneration::NothingToRedo),
            ("simulator.devices", Regeneration::NothingToRedo),
            ("mise.cache", Regeneration::NothingToRedo),
            ("xcode.inactive-derived-data", Regeneration::Rebuild),
            ("project.dependency-directory", Regeneration::Rebuild),
            ("go.build-cache", Regeneration::Rebuild),
            ("deno.gen", Regeneration::Rebuild),
            ("container.build-cache", Regeneration::Rebuild),
            ("cargo.registry-cache", Regeneration::Download),
            ("homebrew.cleanup", Regeneration::Download),
            ("cocoapods.cache", Regeneration::Download),
            ("git.linked-worktree", Regeneration::Unknown),
        ];
        for (id, value) in expected {
            assert_eq!(regeneration(&registry, id), value, "{id}");
        }
        assert_eq!(
            regeneration(&registry, "no.such-rule"),
            Regeneration::Unknown
        );
    }

    #[test]
    fn the_orphan_layout_of_derived_data_is_an_orphan() {
        assert_eq!(
            project_fact(
                "xcode.inactive-derived-data",
                "derived-data-orphan-v1",
                ProjectFact::NoProject
            ),
            ProjectFact::Orphan
        );
        assert_eq!(
            project_fact(
                "project.dependency-directory",
                "derived-data-orphan-v1",
                ProjectFact::Active
            ),
            ProjectFact::Active
        );
    }
}
