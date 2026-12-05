use std::fmt;

use serde::Deserialize;

use crate::budget::{Bound, Budgets};

pub const DEFAULT_REGRESSION_PERCENT: u32 = 25;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recorded {
    pub measure: String,
    pub unit: String,
    pub bound: Bound,
    pub value: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Results {
    pub results: Vec<Recorded>,
}

impl Results {
    pub fn parse(text: &str) -> Result<Self, String> {
        serde_json::from_str(text).map_err(|error| format!("the result file is not valid: {error}"))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Finding {
    Ok {
        measure: String,
        change_percent: f64,
    },
    Regression {
        measure: String,
        unit: String,
        base: u64,
        head: u64,
        change_percent: f64,
        allowed_percent: u32,
    },
    OverBudget {
        measure: String,
        unit: String,
        head: u64,
        limit: u64,
    },
    Missing {
        measure: String,
    },
    New {
        measure: String,
    },
}

impl Finding {
    #[must_use]
    pub const fn is_failure(&self) -> bool {
        matches!(
            self,
            Self::Regression { .. } | Self::OverBudget { .. } | Self::Missing { .. }
        )
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok {
                measure,
                change_percent,
            } => write!(formatter, "ok {measure}: {change_percent:+.1}%"),
            Self::Regression {
                measure,
                unit,
                base,
                head,
                change_percent,
                allowed_percent,
            } => write!(
                formatter,
                "REGRESSION {measure}: base {base} {unit}, head {head} {unit}, {change_percent:+.1}% worse, allowed {allowed_percent}%"
            ),
            Self::OverBudget {
                measure,
                unit,
                head,
                limit,
            } => write!(
                formatter,
                "OVER_BUDGET {measure}: head {head} {unit}, limit {limit} {unit}"
            ),
            Self::Missing { measure } => {
                write!(formatter, "MISSING {measure}: the head has no result")
            }
            Self::New { measure } => write!(formatter, "new {measure}: the base has no result"),
        }
    }
}

#[expect(
    clippy::cast_precision_loss,
    reason = "a percentage of benchmark values, which need no exact integer"
)]
fn worsening_percent(bound: Bound, base: u64, head: u64) -> f64 {
    let (worse, better): (u64, u64) = match bound {
        Bound::Maximum => (head, base),
        Bound::Minimum => (base, head),
    };
    if worse == better {
        return 0.0;
    }
    if base == 0 {
        return f64::INFINITY;
    }
    let difference: f64 = worse as f64 - better as f64;
    difference / base as f64 * 100.0
}

#[must_use]
pub fn compare(base: &Results, head: &Results, budgets: &Budgets) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();
    for recorded in &head.results {
        let budget = budgets.of(&recorded.measure);
        if let Some(budget) = budget
            && budget.bound == recorded.bound
            && budget.unit == recorded.unit
            && !recorded.bound.admits(recorded.value, budget.limit)
        {
            findings.push(Finding::OverBudget {
                measure: recorded.measure.clone(),
                unit: recorded.unit.clone(),
                head: recorded.value,
                limit: budget.limit,
            });
            continue;
        }
        let Some(before) = base
            .results
            .iter()
            .find(|candidate| candidate.measure == recorded.measure)
        else {
            findings.push(Finding::New {
                measure: recorded.measure.clone(),
            });
            continue;
        };
        let allowed_percent: u32 = budget
            .and_then(|budget| budget.regression_percent)
            .unwrap_or(DEFAULT_REGRESSION_PERCENT);
        let change_percent: f64 = worsening_percent(recorded.bound, before.value, recorded.value);
        if change_percent > f64::from(allowed_percent) {
            findings.push(Finding::Regression {
                measure: recorded.measure.clone(),
                unit: recorded.unit.clone(),
                base: before.value,
                head: recorded.value,
                change_percent,
                allowed_percent,
            });
        } else {
            findings.push(Finding::Ok {
                measure: recorded.measure.clone(),
                change_percent,
            });
        }
    }
    for before in &base.results {
        if !head
            .results
            .iter()
            .any(|candidate| candidate.measure == before.measure)
        {
            findings.push(Finding::Missing {
                measure: before.measure.clone(),
            });
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::{Finding, Results, compare};
    use crate::budget::Budgets;

    const BUDGETS: &str = r#"
schema_version = 1

[[budget]]
measure = "render.history"
unit = "nanoseconds"
bound = "maximum"
limit = 5000000
regression_percent = 20
note = "test"

[[budget]]
measure = "scan.throughput"
unit = "entries_per_second"
bound = "minimum"
limit = 20000
note = "test"
"#;

    fn results(text: &str) -> Results {
        Results::parse(text).unwrap()
    }

    fn budgets() -> Budgets {
        Budgets::parse(BUDGETS).unwrap()
    }

    #[test]
    fn a_slower_head_beyond_the_allowance_is_a_regression_that_names_the_measure() {
        let base = results(
            r#"{"results":[{"measure":"render.history","unit":"nanoseconds","bound":"maximum","value":1000000}]}"#,
        );
        let head = results(
            r#"{"results":[{"measure":"render.history","unit":"nanoseconds","bound":"maximum","value":1300000}]}"#,
        );
        let findings = compare(&base, &head, &budgets());
        assert!(matches!(
            findings.as_slice(),
            [Finding::Regression { measure, allowed_percent: 20, .. }] if measure == "render.history"
        ));
        assert!(
            findings[0]
                .to_string()
                .starts_with("REGRESSION render.history")
        );
    }

    #[test]
    fn a_change_within_the_allowance_and_an_improvement_pass() {
        let base = results(
            r#"{"results":[{"measure":"render.history","unit":"nanoseconds","bound":"maximum","value":1000000},{"measure":"scan.throughput","unit":"entries_per_second","bound":"minimum","value":100000}]}"#,
        );
        let head = results(
            r#"{"results":[{"measure":"render.history","unit":"nanoseconds","bound":"maximum","value":1100000},{"measure":"scan.throughput","unit":"entries_per_second","bound":"minimum","value":150000}]}"#,
        );
        assert!(
            compare(&base, &head, &budgets())
                .iter()
                .all(|finding| !finding.is_failure())
        );
    }

    #[test]
    fn a_lower_throughput_beyond_the_default_allowance_is_a_regression() {
        let base = results(
            r#"{"results":[{"measure":"scan.throughput","unit":"entries_per_second","bound":"minimum","value":100000}]}"#,
        );
        let head = results(
            r#"{"results":[{"measure":"scan.throughput","unit":"entries_per_second","bound":"minimum","value":60000}]}"#,
        );
        assert!(matches!(
            compare(&base, &head, &budgets()).as_slice(),
            [Finding::Regression { .. }]
        ));
    }

    #[test]
    fn a_value_outside_the_limit_is_over_budget_without_a_base() {
        let base = results(r#"{"results":[]}"#);
        let head = results(
            r#"{"results":[{"measure":"render.history","unit":"nanoseconds","bound":"maximum","value":9000000}]}"#,
        );
        assert!(matches!(
            compare(&base, &head, &budgets()).as_slice(),
            [Finding::OverBudget { .. }]
        ));
    }

    #[test]
    fn a_removed_measure_fails_and_a_new_measure_does_not() {
        let base = results(
            r#"{"results":[{"measure":"render.old","unit":"nanoseconds","bound":"maximum","value":1}]}"#,
        );
        let head = results(
            r#"{"results":[{"measure":"render.new","unit":"nanoseconds","bound":"maximum","value":1}]}"#,
        );
        let findings = compare(&base, &head, &budgets());
        assert!(matches!(findings[0], Finding::New { .. }));
        assert!(matches!(findings[1], Finding::Missing { .. }));
        assert!(findings.iter().any(Finding::is_failure));
    }
}
