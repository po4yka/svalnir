//! The budgets file of the suites and the check of a measure against its
//! budget.
//!
//! The tracked file `crates/svalnir-bench/budgets.toml` gives one limit for
//! each measure of [`crate::suites`]. A budget is a development limit of
//! this crate. It is not an approved limit of a release gate, and a run on
//! a development host is a measurement of that host, not a validation
//! record (`docs/VALIDATION.md` section 10).

use std::fmt;

use serde::{Deserialize, Serialize};

/// The version of the budgets file that this build reads.
pub const BUDGETS_SCHEMA_VERSION: u32 = 1;

/// The tracked budgets file, as text. A run uses it when no other file is
/// given.
pub const DEFAULT_BUDGETS: &str = include_str!("../budgets.toml");

/// Which side of the limit is good.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Bound {
    /// The measure must be at or below the limit (a duration, a size).
    Maximum,
    /// The measure must be at or above the limit (a throughput).
    Minimum,
}

impl Bound {
    /// The worst of `values` for this bound: the largest for a maximum, the
    /// smallest for a minimum. `None` for no value.
    pub fn worst(self, values: &[u64]) -> Option<u64> {
        match self {
            Self::Maximum => values.iter().copied().max(),
            Self::Minimum => values.iter().copied().min(),
        }
    }

    /// Whether `value` is on the good side of `limit`. A value equal to the
    /// limit is within it.
    pub fn admits(self, value: u64, limit: u64) -> bool {
        match self {
            Self::Maximum => value <= limit,
            Self::Minimum => value >= limit,
        }
    }
}

/// The budget of one measure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Budget {
    /// The stable name of the measure, for example `scan.throughput`.
    pub measure: String,
    /// The unit of the measure and of the limit.
    pub unit: String,
    /// Which side of the limit is good.
    pub bound: Bound,
    /// The limit. The check compares the worst value of the runs with it.
    pub limit: u64,
    #[serde(default)]
    pub regression_percent: Option<u32>,
    /// The workload and the reason of the limit, for a person.
    pub note: String,
}

/// The budgets file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Budgets {
    /// [`BUDGETS_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// One budget for each measure.
    pub budget: Vec<Budget>,
}

/// Why a budgets file was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BudgetsError {
    /// The text is not a budgets file.
    Syntax(String),
    /// The file has another schema version.
    Version(u32),
    /// Two budgets name the same measure.
    Duplicate(String),
}

impl fmt::Display for BudgetsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax(message) => write!(formatter, "the budgets file is not valid: {message}"),
            Self::Version(version) => write!(
                formatter,
                "the budgets file has schema version {version}; this build reads version {BUDGETS_SCHEMA_VERSION}"
            ),
            Self::Duplicate(measure) => {
                write!(formatter, "the budgets file has two budgets of `{measure}`")
            }
        }
    }
}

impl std::error::Error for BudgetsError {}

impl Budgets {
    /// Parses and checks a budgets file.
    ///
    /// # Errors
    ///
    /// Returns a [`BudgetsError`] for text that is not a budgets file, for
    /// another schema version, or for two budgets of one measure.
    pub fn parse(text: &str) -> Result<Self, BudgetsError> {
        let budgets: Self =
            toml::from_str(text).map_err(|error| BudgetsError::Syntax(error.to_string()))?;
        if budgets.schema_version != BUDGETS_SCHEMA_VERSION {
            return Err(BudgetsError::Version(budgets.schema_version));
        }
        let mut names: Vec<&str> = Vec::new();
        for budget in &budgets.budget {
            if names.contains(&budget.measure.as_str()) {
                return Err(BudgetsError::Duplicate(budget.measure.clone()));
            }
            names.push(&budget.measure);
        }
        Ok(budgets)
    }

    /// The budget of `measure`.
    pub fn of(&self, measure: &str) -> Option<&Budget> {
        self.budget.iter().find(|budget| budget.measure == measure)
    }
}

/// The verdict of one measure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// The worst value is within the budget.
    WithinBudget,
    /// The worst value is outside the budget.
    OverBudget,
    /// The budgets file has no budget of the measure.
    NoBudget,
}

/// One measure of a run with its budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MeasureReport {
    /// The stable name of the measure.
    pub measure: &'static str,
    /// The unit of the values.
    pub unit: &'static str,
    /// Which side of the limit is good.
    pub bound: Bound,
    /// One value for each run, in the sequence of the runs.
    pub values: Vec<u64>,
    /// The worst value of the runs.
    pub worst: u64,
    /// The limit of the budget, when the file has one.
    pub limit: Option<u64>,
    /// The verdict of the worst value.
    pub verdict: Verdict,
}

impl MeasureReport {
    /// Compares the worst of `values` with the budget of `measure`.
    /// Returns `None` for no value.
    pub fn check(
        measure: &'static str,
        unit: &'static str,
        bound: Bound,
        values: Vec<u64>,
        budgets: &Budgets,
    ) -> Option<Self> {
        let worst: u64 = bound.worst(&values)?;
        let limit: Option<u64> = budgets
            .of(measure)
            .filter(|budget| budget.bound == bound && budget.unit == unit)
            .map(|budget| budget.limit);
        let verdict: Verdict = match limit {
            Some(limit) if bound.admits(worst, limit) => Verdict::WithinBudget,
            Some(_) => Verdict::OverBudget,
            None => Verdict::NoBudget,
        };
        Some(Self {
            measure,
            unit,
            bound,
            values,
            worst,
            limit,
            verdict,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Bound, Budgets, BudgetsError, DEFAULT_BUDGETS, MeasureReport, Verdict};

    #[test]
    fn the_tracked_file_has_one_budget_for_each_measure_of_the_suites() {
        let budgets: Budgets = Budgets::parse(DEFAULT_BUDGETS).unwrap();
        for (measure, unit, bound) in crate::suites::MEASURES {
            let budget = budgets
                .of(measure)
                .unwrap_or_else(|| panic!("no budget of {measure}"));
            assert_eq!(budget.unit, unit, "{measure}");
            assert_eq!(budget.bound, bound, "{measure}");
            assert!(budget.limit > 0, "{measure}");
        }
        assert_eq!(budgets.budget.len(), crate::suites::MEASURES.len());
    }

    #[test]
    fn a_file_with_another_version_or_a_duplicate_is_refused() {
        assert_eq!(
            Budgets::parse("schema_version = 2\nbudget = []\n"),
            Err(BudgetsError::Version(2))
        );
        let duplicate = r#"
schema_version = 1
[[budget]]
measure = "a"
unit = "nanoseconds"
bound = "maximum"
limit = 1
note = ""
[[budget]]
measure = "a"
unit = "nanoseconds"
bound = "maximum"
limit = 2
note = ""
"#;
        assert_eq!(
            Budgets::parse(duplicate),
            Err(BudgetsError::Duplicate("a".to_owned()))
        );
        assert!(matches!(
            Budgets::parse("schema_version = 1\nbudget = [{measure = \"a\"}]\n"),
            Err(BudgetsError::Syntax(_))
        ));
    }

    #[test]
    fn the_check_uses_the_worst_value_of_the_runs() {
        let budgets = Budgets::parse(
            r#"
schema_version = 1
[[budget]]
measure = "time"
unit = "nanoseconds"
bound = "maximum"
limit = 100
note = ""
[[budget]]
measure = "rate"
unit = "entries_per_second"
bound = "minimum"
limit = 50
note = ""
"#,
        )
        .unwrap();
        let time = |values: Vec<u64>| {
            MeasureReport::check("time", "nanoseconds", Bound::Maximum, values, &budgets).unwrap()
        };
        assert_eq!(time(vec![10, 100]).verdict, Verdict::WithinBudget);
        let over = time(vec![10, 101, 20]);
        assert_eq!((over.worst, over.verdict), (101, Verdict::OverBudget));
        let rate = |values: Vec<u64>| {
            MeasureReport::check(
                "rate",
                "entries_per_second",
                Bound::Minimum,
                values,
                &budgets,
            )
            .unwrap()
        };
        assert_eq!(rate(vec![60, 50]).verdict, Verdict::WithinBudget);
        assert_eq!(rate(vec![60, 49]).verdict, Verdict::OverBudget);
        // A measure with no budget, or with a budget of another unit, has
        // no verdict.
        let other = MeasureReport::check("time", "bytes", Bound::Maximum, vec![1], &budgets);
        assert_eq!(other.unwrap().verdict, Verdict::NoBudget);
        assert!(
            MeasureReport::check("time", "nanoseconds", Bound::Maximum, vec![], &budgets).is_none()
        );
    }
}
