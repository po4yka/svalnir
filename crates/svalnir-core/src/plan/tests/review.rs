use super::{
    BUILT_AT, Fixture, charge, clock_at, declaration, entry, manual_validated, path, planned,
    request, rule, trash,
};
use crate::action::{Checked, FileBinding, FileObjectType, TargetBinding};
use crate::file::InodeNumber;
use crate::id::{RootId, VolumeId};
use crate::plan::{
    CleanupEntry, ModeSelection, OmissionReason, PlanBuildError, PlanExplanation, PlanOutcome,
    TargetExplanation, build_cleanup_plan, explain,
};
use crate::policy::ProtectionFact;
use crate::quantity::{Bytes, EntryCount};
use crate::rule::{HardLinkPolicy, Rule};

fn reasons(outcome: &PlanOutcome, name: &str) -> Vec<OmissionReason> {
    let target_id: String = format!("target_{name}");
    outcome
        .preview
        .omitted
        .iter()
        .find(|omission| omission.target_id.as_str() == target_id)
        .map_or_default(|omission| omission.reasons.clone())
}

#[test]
fn the_evict_mode_charges_no_more_than_one_pass_of_the_rule() {
    let fixture: Fixture = Fixture::new();
    let mut declaration = declaration(manual_validated());
    declaration.budget.per_candidate = charge(200, 100);
    declaration.budget.per_pass = charge(250, 1_000);
    let rule: Rule = Checked::new(declaration).unwrap();
    let entries: [CleanupEntry; 3] = [entry("a", 100), entry("b", 200), entry("c", 50)];

    let selection = ModeSelection::Evict { rule: Ok(&rule) };
    let outcome: PlanOutcome =
        build_cleanup_plan(&fixture.context(), &request(selection, &entries)).unwrap();
    assert_eq!(planned(&outcome), ["target_a", "target_c"]);
    assert_eq!(reasons(&outcome, "b"), [OmissionReason::ExceedsPlanLimit]);
    assert_eq!(
        outcome.plan.as_ref().unwrap().limits.work,
        Some(charge(150, 20))
    );

    let outcome: PlanOutcome = trash(&entries);
    assert_eq!(planned(&outcome), ["target_a", "target_b", "target_c"]);
}

fn named(id: &str, name: &str) -> CleanupEntry {
    let mut entry: CleanupEntry = entry(id, 100);
    entry.path = path(&format!("/Users/a/Library/Caches/{name}"));
    entry.relative_entry = path(name);
    entry
}

#[test]
fn two_entries_with_names_that_are_not_ascii_are_two_entries() {
    let entries: [CleanupEntry; 4] = [
        named("a", "фото1.jpg"),
        named("b", "фото2.jpg"),
        named("c", "é"),
        named("d", "b/c"),
    ];
    let outcome: PlanOutcome = trash(&entries);
    assert_eq!(outcome.preview.omitted, []);
    assert_eq!(
        planned(&outcome),
        ["target_a", "target_b", "target_c", "target_d"]
    );

    let entries: [CleanupEntry; 3] = [
        named("a", "Фото"),
        named("b", "фото/2026"),
        named("c", "фото2"),
    ];
    let outcome: PlanOutcome = trash(&entries);
    assert_eq!(planned(&outcome), ["target_a", "target_c"]);
    assert_eq!(
        reasons(&outcome, "b"),
        [OmissionReason::OverlapsSelectedEntry]
    );
}

#[test]
fn one_object_with_two_names_has_one_step_and_one_charge() {
    let first: CleanupEntry = entry("a", 100);
    let mut alias: CleanupEntry = entry("b", 100);
    alias.object = first.object;
    let entries: [CleanupEntry; 2] = [alias.clone(), first.clone()];
    let outcome: PlanOutcome = trash(&entries);
    assert_eq!(planned(&outcome), ["target_a"]);
    assert_eq!(
        reasons(&outcome, "b"),
        [OmissionReason::OverlapsSelectedEntry]
    );
    assert_eq!(
        outcome.plan.as_ref().unwrap().limits.work,
        Some(charge(100, 10))
    );

    let mut other_volume: CleanupEntry = alias.clone();
    other_volume.volume_id = VolumeId::new("volume_other").unwrap();
    let outcome: PlanOutcome = trash(&[first.clone(), other_volume]);
    assert_eq!(planned(&outcome), ["target_a", "target_b"]);

    let mut unknown_first: CleanupEntry = first;
    unknown_first.object = None;
    let mut unknown_second: CleanupEntry = alias;
    unknown_second.object = None;
    let outcome: PlanOutcome = trash(&[unknown_first, unknown_second]);
    assert_eq!(planned(&outcome), ["target_a", "target_b"]);
}

#[test]
fn an_entry_inside_a_repeated_object_is_left_out() {
    let in_alias = |id: &str, name: &str| {
        let mut entry: CleanupEntry = entry(id, 100);
        entry.root_id = RootId::new("root_alias").unwrap();
        entry.root_path = path("/Users/a/Library/Saved/Alias");
        entry.path = path(&format!("/Users/a/Library/Saved/Alias/{name}"));
        entry.relative_entry = path(name);
        entry
    };
    let first: CleanupEntry = named("a", "d");
    let mut alias: CleanupEntry = in_alias("b", "d");
    alias.object = first.object;
    let inside: CleanupEntry = in_alias("c", "d/e");
    let outcome: PlanOutcome = trash(&[inside, alias, first]);
    assert_eq!(planned(&outcome), ["target_a"]);
    for name in ["b", "c"] {
        assert_eq!(
            reasons(&outcome, name),
            [OmissionReason::OverlapsSelectedEntry],
            "{name}"
        );
    }
}

#[test]
fn a_target_of_a_trash_plan_has_no_estimate_of_reclaimable_bytes() {
    let fixture: Fixture = Fixture::new();
    let rule: Rule = rule();
    let mut protected: CleanupEntry = entry("b", 100);
    protected.hard_protection = ProtectionFact::Protected;
    let entries: [CleanupEntry; 2] = [entry("a", 100), protected];
    let reclaimable = |selection: ModeSelection<'_>| {
        let outcome: PlanOutcome =
            build_cleanup_plan(&fixture.context(), &request(selection, &entries)).unwrap();
        let explanation: PlanExplanation = explain(&outcome, &clock_at(BUILT_AT + 60));
        let [omission] = explanation.omitted.as_slice() else {
            panic!("one entry was left out");
        };
        let of_target = match explanation.targets.as_slice() {
            [TargetExplanation::File { estimate, .. }] => estimate.estimated_reclaimable_bytes,
            _ => panic!("the plan has one file target"),
        };
        assert_eq!(omission.estimate.estimated_reclaimable_bytes, of_target);
        let [TargetExplanation::File { estimate, .. }] = explanation.targets.as_slice() else {
            panic!("the plan has one file target");
        };
        assert_eq!(estimate.logical_bytes, Some(Bytes::new(100)));
        estimate.estimated_reclaimable_bytes
    };
    assert_eq!(reclaimable(ModeSelection::Trash), None);
    assert_eq!(
        reclaimable(ModeSelection::Permanent(super::tree_digest)),
        Some(Bytes::new(50))
    );
    assert_eq!(
        reclaimable(ModeSelection::Evict { rule: Ok(&rule) }),
        Some(Bytes::new(50))
    );
}

fn first_binding(outcome: &PlanOutcome) -> FileBinding {
    match &outcome.plan.as_ref().unwrap().targets[0].binding {
        TargetBinding::File(file) => file.clone(),
        _ => panic!("the target is a file target"),
    }
}

#[test]
fn the_plan_binds_the_root_and_the_rule_layout_of_each_entry() {
    let fixture: Fixture = Fixture::new();
    let rule: Rule = rule();
    let entries: [CleanupEntry; 1] = [entry("a", 100)];
    let evidence = entries[0].rule.clone().unwrap();

    let selection = ModeSelection::Evict { rule: Ok(&rule) };
    let outcome: PlanOutcome =
        build_cleanup_plan(&fixture.context(), &request(selection, &entries)).unwrap();
    let file: FileBinding = first_binding(&outcome);
    assert_eq!(file.root_path, entries[0].root_path);
    assert_eq!(file.root_object, entries[0].root_object);
    assert_eq!(file.rule, Some(evidence.rule));
    assert_eq!(file.layout, Some(evidence.layout));
    assert_eq!(file.hard_links, HardLinkPolicy::Refuse);
    let mut confined = declaration(manual_validated());
    for support in &mut confined.layouts {
        support.hard_links = HardLinkPolicy::Confined;
    }
    let confined: Rule = Checked::new(confined).unwrap();
    let selection = ModeSelection::Evict {
        rule: Ok(&confined),
    };
    let outcome: PlanOutcome =
        build_cleanup_plan(&fixture.context(), &request(selection, &entries)).unwrap();
    assert_eq!(first_binding(&outcome).hard_links, HardLinkPolicy::Confined);

    let file: FileBinding = first_binding(&trash(&entries));
    assert_eq!(file.root_path, entries[0].root_path);
    assert_eq!(file.root_object, entries[0].root_object);
    assert_eq!(file.rule, None);
    assert_eq!(file.layout, None);
    assert_eq!(file.hard_links, HardLinkPolicy::Refuse);

    let mut other: CleanupEntry = entry("b", 100);
    other.root_object.inode = InodeNumber::new(9);
    let entries: [CleanupEntry; 2] = [entry("a", 100), other];
    assert_eq!(
        build_cleanup_plan(&fixture.context(), &request(ModeSelection::Trash, &entries))
            .unwrap_err(),
        PlanBuildError::RootPath
    );
}

#[test]
fn the_evict_mode_leaves_out_a_hard_linked_object_of_a_rule_that_skips_them() {
    let fixture: Fixture = Fixture::new();
    let evict = |rule: &Rule, entries: &[CleanupEntry]| {
        let selection = ModeSelection::Evict { rule: Ok(rule) };
        build_cleanup_plan(&fixture.context(), &request(selection, entries)).unwrap()
    };
    let file = |id: &str, link_count: Option<u64>| {
        let mut entry: CleanupEntry = entry(id, 100);
        entry.object_type = FileObjectType::RegularFile;
        entry.link_count = link_count.map(EntryCount::new);
        entry
    };
    let rule: Rule = rule();
    assert!(rule.exclusions.skip_hard_linked);
    let mut directory: CleanupEntry = entry("d", 100);
    directory.link_count = Some(EntryCount::new(7));
    let mut unknown_directory: CleanupEntry = entry("e", 100);
    unknown_directory.link_count = None;
    let entries: [CleanupEntry; 6] = [
        file("a", Some(1)),
        file("b", Some(2)),
        file("c", None),
        directory,
        unknown_directory,
        file("f", Some(0)),
    ];
    let outcome: PlanOutcome = evict(&rule, &entries);
    assert_eq!(planned(&outcome), ["target_a", "target_d", "target_e"]);
    assert_eq!(reasons(&outcome, "b"), [OmissionReason::RuleExclusion]);
    assert_eq!(reasons(&outcome, "c"), [OmissionReason::LinkCountUnknown]);
    assert_eq!(reasons(&outcome, "f"), [OmissionReason::RuleExclusion]);

    let mut declaration = declaration(manual_validated());
    declaration.exclusions.skip_hard_linked = false;
    let accounting: Rule = Checked::new(declaration).unwrap();
    assert_eq!(planned(&evict(&accounting, &entries)).len(), entries.len());

    assert_eq!(planned(&trash(&entries)).len(), entries.len());
}
