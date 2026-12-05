//! The cleanup browser of the Cleanup section (`DESIGN.md`, "Cleanup
//! browser", backlog task `CLN-06`): each unit of each rule of the
//! inspection of the window in one list, with a group, a sort order, a text
//! filter, and the detail of one unit. The model is pure: it reads the
//! snapshot of a complete inspection and changes nothing.

use std::cmp::Ordering;
use std::time::SystemTime;

use svalnir_core::rule::EligibilityPredicate;
use svalnir_core::rule::regret::RegretClass;

use super::cleanup::{CleanupSnapshot, RuleInspection, UnitRow};

/// The largest number of rows that the browser shows.
pub const MAX_BROWSER_ROWS: usize = 200;

/// The group of the browser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BrowserGroup {
    /// One group for each rule.
    #[default]
    Rule,
    /// One group for each project; a unit with no project is in "No
    /// project".
    Project,
    /// One group for each class of regret, in the order of regret.
    Class,
}

/// The sort order of the rows of a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BrowserSort {
    /// The larger size first; a unit with no size last.
    #[default]
    Reclaim,
    /// The oldest activity first; a unit with no time last.
    Age,
    /// The path, in the sequence of its text.
    Name,
}

/// The state of the browser.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BrowserState {
    /// The group.
    pub group: BrowserGroup,
    /// The sort order.
    pub sort: BrowserSort,
    /// The text filter. An empty text matches each unit.
    pub filter: String,
    /// The unit whose detail is open: its rule and its path.
    pub open: Option<(String, String)>,
}

/// One row: a unit and its rule.
#[derive(Debug, Clone, Copy)]
pub struct BrowserRow<'a> {
    /// The rule of the unit.
    pub rule: &'a RuleInspection,
    /// The unit.
    pub unit: &'a UnitRow,
}

/// One group of rows.
#[derive(Debug, Clone)]
pub struct BrowserGroupView<'a> {
    /// The title.
    pub title: String,
    /// The number of units of the group that match the filter.
    pub matched: usize,
    /// The rows that the browser shows.
    pub rows: Vec<BrowserRow<'a>>,
}

/// The rows of the browser.
#[derive(Debug, Clone, Default)]
pub struct BrowserView<'a> {
    /// The groups, in their order.
    pub groups: Vec<BrowserGroupView<'a>>,
    /// The number of units that match the filter.
    pub matched: usize,
    /// The number of rows that the browser shows, at most
    /// [`MAX_BROWSER_ROWS`].
    pub shown: usize,
}

/// The title of the group of a unit with no project.
pub const NO_PROJECT: &str = "No project";

/// The title of the group of a unit with no class.
pub const NO_CLASS: &str = "Class not known";

/// Whether `row` matches the text `filter`, with the case of letters
/// ignored: the path, the rule, the layout, or the project has it.
fn matches(row: &BrowserRow<'_>, filter: &str) -> bool {
    let filter: String = filter.trim().to_lowercase();
    if filter.is_empty() {
        return true;
    }
    let facts = &row.unit.facts;
    [
        Some(row.unit.path.as_str()),
        Some(row.rule.rule.as_str()),
        facts.layout.as_deref(),
        facts.project.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(|text| text.to_lowercase().contains(&filter))
}

/// The key of the group of `row`, and its title.
fn group_of(row: &BrowserRow<'_>, group: BrowserGroup) -> (u8, String) {
    match group {
        BrowserGroup::Rule => (0, row.rule.rule.clone()),
        BrowserGroup::Project => row
            .unit
            .facts
            .project
            .clone()
            .map_or_else(|| (1, NO_PROJECT.to_owned()), |project| (0, project)),
        BrowserGroup::Class => row.unit.facts.class.map_or_else(
            || (u8::MAX, NO_CLASS.to_owned()),
            |class| {
                let rank: u8 = RegretClass::ALL
                    .iter()
                    .position(|known| *known == class)
                    .and_then(|index| u8::try_from(index).ok())
                    .unwrap_or(u8::MAX);
                (rank, class.name().to_owned())
            },
        ),
    }
}

/// The order of two rows of one group.
fn order(left: &BrowserRow<'_>, right: &BrowserRow<'_>, sort: BrowserSort) -> Ordering {
    let by_path = || left.unit.path.cmp(&right.unit.path);
    match sort {
        BrowserSort::Reclaim => match (left.unit.size, right.unit.size) {
            (Some(a), Some(b)) => b.cmp(&a),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        },
        BrowserSort::Age => {
            let time = |row: &BrowserRow<'_>| row.unit.facts.last_activity;
            match (time(left), time(right)) {
                (Some(a), Some(b)) => a.cmp(&b),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => Ordering::Equal,
            }
        }
        BrowserSort::Name => Ordering::Equal,
    }
    .then_with(by_path)
    .then_with(|| left.rule.rule.cmp(&right.rule.rule))
}

/// The rows of `snapshot` that match the filter of `state`, grouped and
/// sorted, to [`MAX_BROWSER_ROWS`] rows in all.
#[must_use]
pub fn browse<'a>(snapshot: &'a CleanupSnapshot, state: &BrowserState) -> BrowserView<'a> {
    let mut rows: Vec<((u8, String), BrowserRow<'a>)> = snapshot
        .rules
        .iter()
        .flat_map(|rule| rule.units.iter().map(move |unit| BrowserRow { rule, unit }))
        .filter(|row| matches(row, &state.filter))
        .map(|row| (group_of(&row, state.group), row))
        .collect();
    rows.sort_by(|(left_group, left), (right_group, right)| {
        left_group
            .cmp(right_group)
            .then_with(|| order(left, right, state.sort))
    });
    let mut view = BrowserView {
        matched: rows.len(),
        ..BrowserView::default()
    };
    for ((_, title), row) in rows {
        if view.groups.last().is_none_or(|group| group.title != title) {
            view.groups.push(BrowserGroupView {
                title,
                matched: 0,
                rows: Vec::new(),
            });
        }
        if let Some(group) = view.groups.last_mut() {
            group.matched += 1;
            if view.shown < MAX_BROWSER_ROWS {
                group.rows.push(row);
                view.shown += 1;
            }
        }
    }
    view
}

/// The ten predicates of `docs/CLEANUP_RULES.md` section 6 in their
/// sequence.
pub const PREDICATES: [(EligibilityPredicate, &str); 10] = [
    (
        EligibilityPredicate::RuleSupportsLayout,
        "1. The rule supports the layout",
    ),
    (
        EligibilityPredicate::IdentityMatches,
        "2. The identity and the owner match",
    ),
    (
        EligibilityPredicate::WithinAuthorizedScope,
        "3. In the authorized scope",
    ),
    (
        EligibilityPredicate::Regenerable,
        "4. The data can be made again",
    ),
    (
        EligibilityPredicate::AgeAndInactivity,
        "5. Age and inactivity",
    ),
    (
        EligibilityPredicate::ProtocolsValid,
        "6. The protocols are valid",
    ),
    (
        EligibilityPredicate::NoExclusionOverlap,
        "7. No exclusion overlaps",
    ),
    (
        EligibilityPredicate::UnitAndChargeKnown,
        "8. The unit and its charge are known",
    ),
    (
        EligibilityPredicate::ResourcesAvailable,
        "9. Resources are available",
    ),
    (
        EligibilityPredicate::FreshCheck,
        "10. The check before the step",
    ),
];

/// The result of each predicate for `unit`: a refusal sets the predicate
/// that its stable reason names to "not satisfied", or to "unknown" for a
/// reason that ends in `_unknown`; each other predicate is not evaluated by
/// the inspection.
#[must_use]
pub fn predicates(unit: &UnitRow) -> Vec<(&'static str, String)> {
    let reasons: Vec<&str> = unit.reason.as_deref().map_or_else(Vec::new, |reasons| {
        reasons
            .split(", ")
            .filter(|reason| !reason.is_empty())
            .collect()
    });
    PREDICATES
        .iter()
        .map(|(predicate, label)| {
            let set: Vec<&str> = reasons
                .iter()
                .copied()
                .filter(|reason| {
                    svalnir_agent::client::cleanup::explain::reason_predicate(reason)
                        == Some(*predicate)
                })
                .collect();
            let result: String = if set.is_empty() {
                "not evaluated by the inspection".to_owned()
            } else if set.iter().all(|reason| reason.ends_with("_unknown")) {
                format!("unknown ({})", set.join(", "))
            } else {
                format!("not satisfied ({})", set.join(", "))
            };
            (*label, result)
        })
        .collect()
}

/// The age of a time, in whole days, for the detail of a unit.
#[must_use]
pub fn age_days(time: SystemTime, now: SystemTime) -> Option<u64> {
    now.duration_since(time)
        .ok()
        .map(|age| age.as_secs() / 86_400)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;
    use crate::actions::cleanup::{RuleFamily, SizeKind, UnitFacts};

    fn unit(path: &str, size: Option<u64>, facts: UnitFacts, reason: Option<&str>) -> UnitRow {
        UnitRow {
            path: path.to_owned(),
            size,
            size_kind: SizeKind::PrivateAllocated,
            partial: false,
            reason: reason.map(str::to_owned),
            exclude_path: None,
            facts,
            worktree: None,
        }
    }

    fn facts(project: Option<&str>, class: Option<RegretClass>, days: Option<u64>) -> UnitFacts {
        UnitFacts {
            layout: Some("node-modules".to_owned()),
            project: project.map(str::to_owned),
            class,
            last_activity: days.map(|days| UNIX_EPOCH + Duration::from_secs(days * 86_400)),
        }
    }

    fn rule(id: &str, units: Vec<UnitRow>) -> RuleInspection {
        RuleInspection {
            rule: id.to_owned(),
            revision: "r1".to_owned(),
            family: RuleFamily::Project,
            producer: "producer".to_owned(),
            lifecycle: "proposed".to_owned(),
            layouts: Vec::new(),
            plan: None,
            permits_plan: false,
            needs_clear: false,
            project_options: false,
            roots: Vec::new(),
            units,
            units_omitted: 0,
            owner: None,
            notes: Vec::new(),
            problem: None,
        }
    }

    fn snapshot() -> CleanupSnapshot {
        CleanupSnapshot {
            rules: vec![
                rule(
                    "project.dependency-directory",
                    vec![
                        unit(
                            "/Code/app/node_modules",
                            Some(300),
                            facts(Some("/Code/app"), Some(RegretClass::Quiet), Some(10)),
                            None,
                        ),
                        unit(
                            "/Code/web/node_modules",
                            Some(900),
                            facts(Some("/Code/web"), Some(RegretClass::Rebuild), Some(5)),
                            Some("project_busy"),
                        ),
                    ],
                ),
                rule(
                    "cargo.registry-cache",
                    vec![unit(
                        "/Cache/registry",
                        None,
                        facts(None, Some(RegretClass::Download), None),
                        None,
                    )],
                ),
            ],
            captured_at: SystemTime::now(),
            projects: None,
        }
    }

    fn paths(view: &BrowserView<'_>) -> Vec<(String, Vec<String>)> {
        view.groups
            .iter()
            .map(|group| {
                (
                    group.title.clone(),
                    group.rows.iter().map(|row| row.unit.path.clone()).collect(),
                )
            })
            .collect()
    }

    #[test]
    fn the_groups_follow_the_group_control() {
        let snapshot = snapshot();
        let by_rule = browse(&snapshot, &BrowserState::default());
        assert_eq!(
            paths(&by_rule),
            [
                (
                    "cargo.registry-cache".to_owned(),
                    vec!["/Cache/registry".to_owned()]
                ),
                (
                    "project.dependency-directory".to_owned(),
                    vec![
                        "/Code/web/node_modules".to_owned(),
                        "/Code/app/node_modules".to_owned()
                    ]
                ),
            ]
        );
        let by_project = browse(
            &snapshot,
            &BrowserState {
                group: BrowserGroup::Project,
                ..BrowserState::default()
            },
        );
        let titles: Vec<String> = by_project
            .groups
            .iter()
            .map(|group| group.title.clone())
            .collect();
        assert_eq!(titles, ["/Code/app", "/Code/web", NO_PROJECT]);
        let by_class = browse(
            &snapshot,
            &BrowserState {
                group: BrowserGroup::Class,
                ..BrowserState::default()
            },
        );
        let titles: Vec<String> = by_class
            .groups
            .iter()
            .map(|group| group.title.clone())
            .collect();
        assert_eq!(titles, ["quiet", "rebuild", "download"]);
    }

    #[test]
    fn the_sort_and_the_filter_order_and_narrow_the_rows() {
        let snapshot = snapshot();
        let state = |sort: BrowserSort, filter: &str| BrowserState {
            group: BrowserGroup::Class,
            sort,
            filter: filter.to_owned(),
            open: None,
        };
        // One group of each project rule: the age puts the oldest first, and
        // a unit with no time last.
        let mut all = BrowserState {
            sort: BrowserSort::Age,
            ..BrowserState::default()
        };
        let aged = browse(&snapshot, &all);
        assert_eq!(aged.groups[1].rows[0].unit.path, "/Code/web/node_modules");
        all.sort = BrowserSort::Name;
        let named = browse(&snapshot, &all);
        assert_eq!(named.groups[1].rows[0].unit.path, "/Code/app/node_modules");
        // The filter matches the path, the rule, and the project, with the
        // case ignored.
        let web = browse(&snapshot, &state(BrowserSort::Reclaim, "WEB"));
        assert_eq!(web.matched, 1);
        assert_eq!(web.groups[0].title, "rebuild");
        let cargo = browse(&snapshot, &state(BrowserSort::Reclaim, "cargo."));
        assert_eq!(cargo.matched, 1);
        let none = browse(&snapshot, &state(BrowserSort::Reclaim, "nothing"));
        assert_eq!((none.matched, none.groups.len()), (0, 0));
    }

    #[test]
    fn the_list_is_bounded_and_counts_each_match() {
        let units: Vec<UnitRow> = (0..250)
            .map(|index| {
                unit(
                    &format!("/u/{index:03}"),
                    Some(index),
                    UnitFacts::default(),
                    None,
                )
            })
            .collect();
        let snapshot = CleanupSnapshot {
            rules: vec![rule("a.rule", units)],
            captured_at: SystemTime::now(),
            projects: None,
        };
        let view = browse(&snapshot, &BrowserState::default());
        assert_eq!(view.matched, 250);
        assert_eq!(view.shown, MAX_BROWSER_ROWS);
        assert_eq!(view.groups[0].matched, 250);
        assert_eq!(view.groups[0].rows.len(), MAX_BROWSER_ROWS);
    }

    #[test]
    fn a_refusal_sets_the_predicate_that_its_reason_names() {
        let refused = unit(
            "/p",
            None,
            UnitFacts::default(),
            Some("wrong_owner, unit_use_unknown"),
        );
        let results = predicates(&refused);
        assert_eq!(results.len(), 10);
        assert_eq!(results[1].1, "not satisfied (wrong_owner)");
        assert!(
            results
                .iter()
                .any(|(_, result)| result == "unknown (unit_use_unknown)"),
            "{results:?}"
        );
        assert_eq!(results[0].1, "not evaluated by the inspection");
        let clean = unit("/q", None, UnitFacts::default(), None);
        assert!(
            predicates(&clean)
                .iter()
                .all(|(_, result)| result == "not evaluated by the inspection")
        );
    }
}
