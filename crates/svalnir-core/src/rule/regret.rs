//! The order of regret of cleanup candidates.
//!
//! `docs/CLEANUP_RULES.md` section 13, "Order of regret", owns the
//! contract. The class tells how much work the user loses when a unit is
//! removed. It orders a list and a manual selection; it permits nothing and
//! is not an eligibility fact. The caller establishes each fact.

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};

use crate::file::LosslessPath;
use crate::id::RuleId;
use crate::quantity::Bytes;

/// What a tool must do to make the data of a rule again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Regeneration {
    /// No tool needs the data again.
    NothingToRedo,
    /// A tool builds the data again, at a time cost.
    Rebuild,
    /// A tool downloads the data again.
    Download,
    /// Not known. It has the class of a download.
    Unknown,
}

/// The project of a unit, as the regret class reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectFact {
    /// The unit belongs to no project.
    NoProject,
    /// The project of the unit is gone.
    Orphan,
    /// The project is quiet, or, for a manual plan, its checkout is below
    /// the newest checkouts that the selection keeps.
    Quiet,
    /// The project is active.
    Active,
    /// The state of the project is not known.
    Unknown,
}

/// The class of regret of a unit, from the least regret to the most. The
/// derived order is that sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegretClass {
    /// No tool needs the data again.
    NothingToRedo,
    /// The project of the unit is gone.
    Orphan,
    /// The project of the unit is quiet.
    Quiet,
    /// A tool builds the data again.
    Rebuild,
    /// A tool downloads the data again, or the regeneration is not known.
    Download,
}

impl RegretClass {
    /// Each class, from the least regret to the most.
    pub const ALL: [Self; 5] = [
        Self::NothingToRedo,
        Self::Orphan,
        Self::Quiet,
        Self::Rebuild,
        Self::Download,
    ];

    /// The stable name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NothingToRedo => "nothing_to_redo",
            Self::Orphan => "orphan",
            Self::Quiet => "quiet",
            Self::Rebuild => "rebuild",
            Self::Download => "download",
        }
    }

    /// The class with the stable name `name`.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|class| class.name() == name)
    }
}

/// The facts of one unit that its class reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RegretFacts {
    /// The regeneration of the rule.
    pub regeneration: Regeneration,
    /// The project of the unit.
    pub project: ProjectFact,
}

/// The class of a unit with `facts`, as the table of
/// `docs/CLEANUP_RULES.md` section 13 gives it: the first condition that
/// applies, in the sequence of the classes.
#[must_use]
pub const fn regret_class(facts: &RegretFacts) -> RegretClass {
    match (facts.regeneration, facts.project) {
        (Regeneration::NothingToRedo, _) => RegretClass::NothingToRedo,
        (_, ProjectFact::Orphan) => RegretClass::Orphan,
        (_, ProjectFact::Quiet) => RegretClass::Quiet,
        (Regeneration::Rebuild, _) => RegretClass::Rebuild,
        (Regeneration::Download | Regeneration::Unknown, _) => RegretClass::Download,
    }
}

/// The key of one unit in the order of regret.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RegretKey<'a> {
    /// The class.
    pub class: RegretClass,
    /// The reclaim estimate, when the unit has one.
    pub reclaim: Option<Bytes>,
    /// The rule of the unit.
    pub rule: &'a RuleId,
    /// The path of the unit.
    pub path: &'a LosslessPath,
}

impl Ord for RegretKey<'_> {
    /// The class first, then the larger reclaim estimate (a unit with no
    /// figure after each unit with one), then the rule identity, then the
    /// path as bytes. The order is total.
    fn cmp(&self, other: &Self) -> Ordering {
        let reclaim = |key: &Self| match key.reclaim {
            // Larger first: compare the reverse of the figure.
            Some(bytes) => (0_u8, std::cmp::Reverse(bytes)),
            None => (1_u8, std::cmp::Reverse(Bytes::new(0))),
        };
        self.class
            .cmp(&other.class)
            .then_with(|| reclaim(self).cmp(&reclaim(other)))
            .then_with(|| self.rule.as_str().cmp(other.rule.as_str()))
            .then_with(|| self.path.as_bytes().cmp(other.path.as_bytes()))
    }
}

impl PartialOrd for RegretKey<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Sorts `items` in the order of regret of their keys. The sort is stable,
/// so two items with one key keep their sequence.
pub fn sort_by_regret<T>(items: &mut [T], key: impl for<'k> Fn(&'k T) -> RegretKey<'k>) {
    items.sort_by(|left, right| key(left).cmp(&key(right)));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class(regeneration: Regeneration, project: ProjectFact) -> RegretClass {
        regret_class(&RegretFacts {
            regeneration,
            project,
        })
    }

    #[test]
    fn each_class_has_its_condition() {
        use ProjectFact as P;
        use Regeneration as R;
        let table: [(R, P, RegretClass); 14] = [
            (R::NothingToRedo, P::NoProject, RegretClass::NothingToRedo),
            (R::NothingToRedo, P::Orphan, RegretClass::NothingToRedo),
            (R::NothingToRedo, P::Active, RegretClass::NothingToRedo),
            (R::Rebuild, P::Orphan, RegretClass::Orphan),
            (R::Download, P::Orphan, RegretClass::Orphan),
            (R::Unknown, P::Orphan, RegretClass::Orphan),
            (R::Rebuild, P::Quiet, RegretClass::Quiet),
            (R::Download, P::Quiet, RegretClass::Quiet),
            (R::Rebuild, P::Active, RegretClass::Rebuild),
            (R::Rebuild, P::NoProject, RegretClass::Rebuild),
            (R::Rebuild, P::Unknown, RegretClass::Rebuild),
            (R::Download, P::Active, RegretClass::Download),
            (R::Download, P::NoProject, RegretClass::Download),
            (R::Unknown, P::Unknown, RegretClass::Download),
        ];
        for (regeneration, project, expected) in table {
            assert_eq!(
                class(regeneration, project),
                expected,
                "{regeneration:?} {project:?}"
            );
        }
    }

    #[test]
    fn the_classes_have_the_sequence_of_the_table_and_stable_names() {
        let mut sorted = RegretClass::ALL;
        sorted.sort();
        assert_eq!(sorted, RegretClass::ALL);
        let names: Vec<&str> = RegretClass::ALL.iter().map(|class| class.name()).collect();
        assert_eq!(
            names,
            ["nothing_to_redo", "orphan", "quiet", "rebuild", "download"]
        );
        for class in RegretClass::ALL {
            assert_eq!(RegretClass::from_name(class.name()), Some(class));
            assert_eq!(
                serde_json::to_value(class).ok(),
                Some(serde_json::Value::String(class.name().to_owned()))
            );
        }
        assert_eq!(RegretClass::from_name("other"), None);
    }

    fn rule(text: &str) -> RuleId {
        RuleId::new(text).unwrap_or_else(|_| unreachable!("a valid rule identity"))
    }

    fn path(text: &str) -> LosslessPath {
        LosslessPath::from_path(std::path::Path::new(text))
            .unwrap_or_else(|_| unreachable!("a valid path"))
    }

    #[test]
    fn the_order_is_total_and_stable() {
        let a = rule("a.rule");
        let b = rule("b.rule");
        let one = path("/p/one");
        let two = path("/p/two");
        // In the expected sequence.
        let keys: Vec<RegretKey<'_>> = vec![
            RegretKey {
                class: RegretClass::NothingToRedo,
                reclaim: None,
                rule: &b,
                path: &two,
            },
            RegretKey {
                class: RegretClass::Quiet,
                reclaim: Some(Bytes::new(9)),
                rule: &b,
                path: &two,
            },
            RegretKey {
                class: RegretClass::Quiet,
                reclaim: Some(Bytes::new(5)),
                rule: &a,
                path: &two,
            },
            RegretKey {
                class: RegretClass::Quiet,
                reclaim: Some(Bytes::new(5)),
                rule: &b,
                path: &one,
            },
            RegretKey {
                class: RegretClass::Quiet,
                reclaim: Some(Bytes::new(5)),
                rule: &b,
                path: &two,
            },
            RegretKey {
                class: RegretClass::Quiet,
                reclaim: Some(Bytes::new(0)),
                rule: &a,
                path: &one,
            },
            RegretKey {
                class: RegretClass::Quiet,
                reclaim: None,
                rule: &a,
                path: &one,
            },
            RegretKey {
                class: RegretClass::Download,
                reclaim: Some(Bytes::new(100)),
                rule: &a,
                path: &one,
            },
        ];
        // Each pair compares in the sequence, in both directions: the order
        // is total and antisymmetric.
        for (index, left) in keys.iter().enumerate() {
            for (other, right) in keys.iter().enumerate() {
                assert_eq!(left.cmp(right), index.cmp(&other), "{index} {other}");
            }
        }
        // Each permutation of the input sorts to the same sequence.
        let mut reversed: Vec<RegretKey<'_>> = keys.iter().rev().cloned().collect();
        reversed.sort();
        assert_eq!(reversed, keys);
        let mut rotated: Vec<RegretKey<'_>> = keys.clone();
        rotated.rotate_left(3);
        rotated.sort();
        assert_eq!(rotated, keys);
    }
}
