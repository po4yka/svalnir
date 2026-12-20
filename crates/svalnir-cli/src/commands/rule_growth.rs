use serde::Serialize;
use svalnir_agent::store::RuleGrowth;

use crate::text::{human_bytes, put_line};

pub(crate) const MAX_GROWTH_ROWS: usize = 5;
pub(crate) const GROWTH_NOTE_BYTES: u64 = 5_000_000_000;

const GROWTH_STATEMENT: &str = "Growth compares complete inspections from the same source with the same roots, rule revision and measurement settings. The estimate can differ from the change in free space.";
const GROWTH_NOTE: &str = "A rule grew by more than 5 GB in the window. `svalnir clean inspect --rule RULE` shows its units; the note authorizes no action.";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct RuleGrowthView {
    pub(crate) rules: Vec<RuleGrowth>,
    pub(crate) comparable_rules: usize,
    pub(crate) statement: &'static str,
    pub(crate) note: Option<&'static str>,
}

pub(crate) fn growth_view(mut growth: Vec<RuleGrowth>) -> RuleGrowthView {
    growth.retain(|row| row.complete);
    let comparable_rules = growth.len();
    growth.retain(|row| row.growth_bytes > 0);
    growth.truncate(MAX_GROWTH_ROWS);
    let above: bool = growth
        .iter()
        .any(|row| u64::try_from(row.growth_bytes).is_ok_and(|bytes| bytes > GROWTH_NOTE_BYTES));
    RuleGrowthView {
        rules: growth,
        comparable_rules,
        statement: GROWTH_STATEMENT,
        note: above.then_some(GROWTH_NOTE),
    }
}

impl RuleGrowthView {
    pub(crate) fn render(&self, out: &mut String) {
        put_line!(out, "\nGrowth by rule (estimate)");
        if self.comparable_rules == 0 {
            put_line!(
                out,
                "  Insufficient data. Each rule needs two comparable, complete measurements in this window."
            );
        } else if self.rules.is_empty() {
            put_line!(out, "  No measured rule grew in the window.");
        }
        for row in &self.rules {
            put_line!(
                out,
                "  {} ({})   +{}   {} -> {}{}",
                row.rule_id,
                row.source.as_str(),
                human_bytes(u64::try_from(row.growth_bytes).unwrap_or(0)),
                human_bytes(row.first_bytes),
                human_bytes(row.last_bytes),
                if row.complete {
                    ""
                } else {
                    "   (not complete)"
                }
            );
        }
        put_line!(out, "  {}", self.statement);
        if let Some(note) = self.note {
            put_line!(out, "  Note: {note}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(rule: &str, growth: i64) -> RuleGrowth {
        RuleGrowth {
            source: svalnir_agent::store::InspectionSource::Manual,
            rule_id: rule.to_owned(),
            first_unix_s: 0,
            last_unix_s: 3_600,
            first_bytes: 0,
            last_bytes: u64::try_from(growth.max(0)).unwrap(),
            growth_bytes: growth,
            complete: true,
        }
    }

    #[test]
    fn an_incomplete_baseline_cannot_trigger_a_growth_alert() {
        let mut partial = row("a", 9_000_000_000);
        partial.complete = false;
        for rows in [vec![], vec![partial]] {
            let view = growth_view(rows);
            let mut text = String::new();
            view.render(&mut text);
            assert!(text.contains("Insufficient data"));
            assert!(view.note.is_none());
        }
        let view = growth_view(vec![row("b", 0)]);
        assert_eq!(view.comparable_rules, 1);
    }

    #[test]
    fn the_view_keeps_the_largest_growths_and_notes_one_above_the_limit() {
        let rows: Vec<RuleGrowth> = vec![
            row("a", 6_000_000_000),
            row("b", 5),
            row("c", 4),
            row("d", 3),
            row("e", 2),
            row("f", 1),
            row("g", 0),
            row("h", -9),
        ];
        let view = growth_view(rows);
        let ids: Vec<&str> = view.rules.iter().map(|row| row.rule_id.as_str()).collect();
        assert_eq!(ids, ["a", "b", "c", "d", "e"]);
        assert!(view.note.is_some());
        let mut text = String::new();
        view.render(&mut text);
        assert!(text.contains("a (manual)"));
        assert_eq!(
            serde_json::to_value(&view).unwrap()["rules"][0]["source"],
            "manual"
        );
        assert!(growth_view(vec![row("b", 5)]).note.is_none());
        assert_eq!(growth_view(vec![row("h", -9)]).rules.len(), 0);
    }
}
