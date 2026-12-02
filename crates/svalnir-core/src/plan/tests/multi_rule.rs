//! A manual eviction plan of more than one rule (`CLN-04`).

use super::{
    Fixture, charge, declaration, entry, limits, manual_validated, planned, request, rule,
    rule_reference,
};
use crate::action::{Checked, TargetBinding};
use crate::id::{RuleId, RuleRevisionId};
use crate::plan::OmissionReason as Reason;
use crate::plan::{CleanupEntry, ModeSelection, PlanBuildError, build_cleanup_plan};
use crate::rule::{Rule, RuleRef, RuleRefusal};

/// The second rule of the tests: the rule of the tests with another
/// identity.
fn other_reference() -> RuleRef {
    RuleRef {
        id: RuleId::new("other.cache").unwrap(),
        revision: RuleRevisionId::new("r1").unwrap(),
    }
}

fn other_rule() -> Rule {
    let mut declaration = declaration(manual_validated());
    declaration.reference = other_reference();
    declaration.budget.per_candidate = charge(4_000, 100);
    declaration.budget.per_pass = charge(5_000, 100);
    Checked::new(declaration).unwrap()
}

/// An entry of the second rule.
fn other_entry(name: &str, bytes: u64) -> CleanupEntry {
    let mut entry = entry(name, bytes);
    if let Some(evidence) = entry.rule.as_mut() {
        evidence.rule = other_reference();
    }
    entry
}

/// The rule that the plan binds for each target, in the sequence of the
/// plan.
fn bound_rules(outcome: &crate::plan::PlanOutcome) -> Vec<(String, String)> {
    outcome.plan.as_ref().map_or_else(Vec::new, |plan| {
        plan.targets
            .iter()
            .map(|target| match &target.binding {
                TargetBinding::File(file) => (
                    target.target_id.as_str().to_owned(),
                    file.rule
                        .as_ref()
                        .map_or_else(String::new, |rule| rule.id.as_str().to_owned()),
                ),
                _ => unreachable!("a file target"),
            })
            .collect()
    })
}

fn reasons_of<'a>(outcome: &'a crate::plan::PlanOutcome, target: &str) -> &'a [Reason] {
    outcome
        .preview
        .omitted
        .iter()
        .find(|omission| omission.target_id.as_str() == target)
        .map_or(&[], |omission| omission.reasons.as_slice())
}

#[test]
fn one_plan_has_the_targets_of_two_rules_and_binds_the_rule_of_each() {
    let first = rule();
    let second = other_rule();
    let rules = [Ok(&first), Ok(&second)];
    let entries = [entry("a", 100), other_entry("b", 200)];
    let fixture = Fixture::new();
    let outcome = build_cleanup_plan(
        &fixture.context(),
        &request(ModeSelection::EvictRules { rules: &rules }, &entries),
    )
    .unwrap();
    assert_eq!(
        bound_rules(&outcome),
        [
            (
                "target_a".to_owned(),
                "svalnir.expired-temporary".to_owned()
            ),
            ("target_b".to_owned(), "other.cache".to_owned()),
        ]
    );
}

#[test]
fn an_entry_of_a_rule_that_the_request_does_not_name_is_left_out() {
    let first = rule();
    let rules = [Ok(&first)];
    let entries = [entry("a", 100), other_entry("b", 200)];
    let outcome = build_cleanup_plan(
        &Fixture::new().context(),
        &request(ModeSelection::EvictRules { rules: &rules }, &entries),
    )
    .unwrap();
    assert_eq!(planned(&outcome), ["target_a"]);
    assert_eq!(reasons_of(&outcome, "target_b"), [Reason::RuleNotSelected]);
}

#[test]
fn a_rule_that_the_registry_refuses_gives_no_plan() {
    let first = rule();
    let rules = [Ok(&first), Err(RuleRefusal::ModeNotValidated)];
    let entries = [entry("a", 100)];
    assert_eq!(
        build_cleanup_plan(
            &Fixture::new().context(),
            &request(ModeSelection::EvictRules { rules: &rules }, &entries),
        )
        .unwrap_err(),
        PlanBuildError::Rule(RuleRefusal::ModeNotValidated)
    );
    // No rule, and one rule two times, give no plan either.
    for rules in [&[][..], &[Ok(&first), Ok(&first)][..]] {
        assert!(matches!(
            build_cleanup_plan(
                &Fixture::new().context(),
                &request(ModeSelection::EvictRules { rules }, &entries),
            ),
            Err(PlanBuildError::Rule(_))
        ));
    }
}

#[test]
fn each_entry_keeps_the_checks_of_its_own_rule() {
    let first = rule();
    // The second rule supports no directory, and the evidence of an entry
    // of a different revision is not its evidence.
    let mut declaration = declaration(manual_validated());
    declaration.reference = other_reference();
    declaration.exclusions.supported_object_types =
        vec![crate::action::FileObjectType::RegularFile];
    let second: Rule = Checked::new(declaration).unwrap();
    let rules = [Ok(&first), Ok(&second)];
    let mut stale = other_entry("c", 100);
    if let Some(evidence) = stale.rule.as_mut() {
        evidence.rule.revision = RuleRevisionId::new("r0").unwrap();
    }
    let entries = [entry("a", 100), other_entry("b", 100), stale];
    let outcome = build_cleanup_plan(
        &Fixture::new().context(),
        &request(ModeSelection::EvictRules { rules: &rules }, &entries),
    )
    .unwrap();
    assert_eq!(planned(&outcome), ["target_a"]);
    assert_eq!(
        reasons_of(&outcome, "target_b"),
        [Reason::ObjectTypeNotSupported]
    );
    assert_eq!(reasons_of(&outcome, "target_c"), [Reason::RuleNotSelected]);
}

#[test]
fn the_targets_of_one_rule_charge_no_more_than_one_pass_of_it() {
    let first = rule();
    // The pass of the second rule is 5000 bytes.
    let second = other_rule();
    let rules = [Ok(&first), Ok(&second)];
    let entries = [
        other_entry("b1", 3_000),
        other_entry("b2", 3_000),
        other_entry("b3", 1_000),
        entry("a1", 9_000),
    ];
    let outcome = build_cleanup_plan(
        &Fixture::new().context(),
        &request(ModeSelection::EvictRules { rules: &rules }, &entries),
    )
    .unwrap();
    // The first rule is not limited by the pass of the second.
    assert_eq!(planned(&outcome), ["target_a1", "target_b1", "target_b3"]);
    assert_eq!(
        reasons_of(&outcome, "target_b2"),
        [Reason::ExceedsPlanLimit]
    );
    // The plan ceiling of the request still applies to the sum.
    let mut narrow = request(ModeSelection::EvictRules { rules: &rules }, &entries);
    narrow.limits = crate::plan::CleanupLimits {
        plan: charge(10_000, 1_000),
        ..limits()
    };
    let outcome = build_cleanup_plan(&Fixture::new().context(), &narrow).unwrap();
    assert_eq!(planned(&outcome), ["target_a1", "target_b3"]);
}

#[test]
fn a_target_that_two_rules_select_is_in_the_plan_one_time() {
    let first = rule();
    let second = other_rule();
    let rules = [Ok(&first), Ok(&second)];
    // One object that both rules found: the same path and the same object.
    let mut twice = other_entry("a", 100);
    twice.target_id = crate::id::TargetId::new("target_a_other").unwrap();
    twice.step_id = crate::id::StepId::new("step_a_other").unwrap();
    let entries = [entry("a", 100), twice];
    let outcome = build_cleanup_plan(
        &Fixture::new().context(),
        &request(ModeSelection::EvictRules { rules: &rules }, &entries),
    )
    .unwrap();
    assert_eq!(planned(&outcome), ["target_a"]);
    assert_eq!(
        reasons_of(&outcome, "target_a_other"),
        [Reason::OverlapsSelectedEntry]
    );
}

#[test]
fn the_single_rule_mode_is_unchanged() {
    let first = rule();
    let entries = [entry("a", 100), other_entry("b", 100)];
    let outcome = build_cleanup_plan(
        &Fixture::new().context(),
        &request(ModeSelection::Evict { rule: Ok(&first) }, &entries),
    )
    .unwrap();
    assert_eq!(planned(&outcome), ["target_a"]);
    assert_eq!(reasons_of(&outcome, "target_b"), [Reason::RuleNotSelected]);
    assert_eq!(rule_reference("r1"), first.reference);
}
