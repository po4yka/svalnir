use std::collections::BTreeMap;

use rusqlite::{TransactionBehavior, params};
use serde::Serialize;

use super::{Store, StoreError};

pub const RULE_TOTAL_INTERVAL_S: i64 = 3_600;
pub const RULE_TOTAL_RETENTION_S: i64 = 30 * 86_400;
pub const MAX_RULE_TOTALS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InspectionSource {
    Manual,
    Scheduled,
}

impl InspectionSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Scheduled => "scheduled",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleTotal {
    pub comparison_key: Option<String>,
    pub rule_id: String,
    pub unit_bytes: u64,
    pub units: u64,
    pub complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleGrowth {
    pub source: InspectionSource,
    pub rule_id: String,
    pub first_unix_s: i64,
    pub last_unix_s: i64,
    pub first_bytes: u64,
    pub last_bytes: u64,
    pub growth_bytes: i64,
    pub complete: bool,
}

struct GrowthSeries {
    key: String,
    empty_since: Option<i64>,
    growth: RuleGrowth,
}

impl GrowthSeries {
    fn extend(&mut self, key: &str, captured: i64, bytes: u64) -> bool {
        let empty = key.ends_with("|empty");
        if self.key != key {
            let (Some((prior, _)), Some((scope, _))) =
                (self.key.split_once('|'), key.split_once('|'))
            else {
                return false;
            };
            if prior != scope {
                return false;
            }
            if !empty {
                let Some(start) = self.empty_since else {
                    return false;
                };
                self.growth.first_unix_s = start;
                self.growth.first_bytes = 0;
                key.clone_into(&mut self.key);
            }
        }
        self.empty_since = empty.then_some(self.empty_since.unwrap_or(captured));
        self.growth.last_unix_s = captured;
        self.growth.last_bytes = bytes;
        self.growth.growth_bytes = stored(bytes) - stored(self.growth.first_bytes);
        true
    }
}

fn stored(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn counter(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

impl Store {
    #[expect(
        clippy::missing_errors_doc,
        reason = "docs/RESOURCE_MODEL.md section 7 owns the contract"
    )]
    pub fn record_rule_totals(
        &mut self,
        captured_unix_s: i64,
        source: InspectionSource,
        totals: &[RuleTotal],
    ) -> Result<bool, StoreError> {
        if totals.len() > MAX_RULE_TOTALS {
            return Err(StoreError::BatchTooLarge {
                size: totals.len(),
                limit: MAX_RULE_TOTALS,
            });
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let newest: Option<i64> = transaction.query_row(
            "SELECT max(captured_unix_s) FROM rule_total WHERE source = ?1 AND captured_unix_s <= ?2",
            params![source.as_str(), captured_unix_s],
            |row| row.get(0),
        )?;
        if newest
            .is_some_and(|newest| captured_unix_s < newest.saturating_add(RULE_TOTAL_INTERVAL_S))
        {
            return Ok(false);
        }
        {
            let mut statement = transaction.prepare_cached(
                "INSERT INTO rule_total (source, comparison_key, rule_id, captured_unix_s,
                 unit_bytes, units, complete) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            for total in totals {
                statement.execute(params![
                    source.as_str(),
                    total.comparison_key,
                    total.rule_id,
                    captured_unix_s,
                    stored(total.unit_bytes),
                    stored(total.units),
                    i64::from(
                        total.complete
                            && total
                                .comparison_key
                                .as_deref()
                                .is_some_and(|key| !key.is_empty())
                            && i64::try_from(total.unit_bytes).is_ok()
                    ),
                ])?;
            }
        }
        transaction.execute(
            "DELETE FROM rule_total WHERE captured_unix_s < ?1",
            [captured_unix_s.saturating_sub(RULE_TOTAL_RETENTION_S)],
        )?;
        transaction.execute(
            "DELETE FROM legacy_rule_total WHERE captured_unix_s < ?1",
            [captured_unix_s.saturating_sub(RULE_TOTAL_RETENTION_S)],
        )?;
        transaction.commit()?;
        Ok(true)
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "docs/RESOURCE_MODEL.md section 7 owns the contract"
    )]
    pub fn rule_growth(
        &self,
        from_unix_s: i64,
        through_unix_s: i64,
    ) -> Result<Vec<RuleGrowth>, StoreError> {
        if self.version()? < 5 {
            return Ok(Vec::new());
        }
        let mut statement = self.connection.prepare(
            "SELECT rule_id, source, comparison_key, captured_unix_s, unit_bytes, complete, units
             FROM rule_total WHERE source IN ('manual','scheduled')
             AND captured_unix_s BETWEEN ?1 AND ?2 ORDER BY source, captured_unix_s, rule_id",
        )?;
        let mut rows = statement.query(params![from_unix_s, through_unix_s])?;
        let mut series = BTreeMap::<(String, InspectionSource), GrowthSeries>::new();
        while let Some(row) = rows.next()? {
            let rule_id: String = row.get(0)?;
            let source = match row.get::<_, String>(1)?.as_str() {
                "manual" => InspectionSource::Manual,
                "scheduled" => InspectionSource::Scheduled,
                _ => {
                    return Err(StoreError::InvalidRow {
                        table: "rule_total",
                        column: "source",
                    });
                }
            };
            let id = (rule_id.clone(), source);
            let comparison_key: Option<String> = row.get(2)?;
            let complete: bool = row.get(5)?;
            let Some(key) = comparison_key.filter(|key| !key.is_empty() && complete) else {
                series.remove(&id);
                continue;
            };
            let captured: i64 = row.get(3)?;
            let bytes = counter(row.get(4)?);
            let empty = key.ends_with("|empty");
            if empty && (bytes != 0 || row.get::<_, i64>(6)? != 0) {
                series.remove(&id);
                continue;
            }
            if let Some(prior) = series.get_mut(&id)
                && prior.extend(&key, captured, bytes)
            {
                continue;
            }
            series.insert(
                id,
                GrowthSeries {
                    key,
                    empty_since: empty.then_some(captured),
                    growth: RuleGrowth {
                        rule_id,
                        source,
                        first_unix_s: captured,
                        last_unix_s: captured,
                        first_bytes: bytes,
                        last_bytes: bytes,
                        growth_bytes: 0,
                        complete: true,
                    },
                },
            );
        }
        let mut latest = BTreeMap::<String, RuleGrowth>::new();
        for GrowthSeries { growth, .. } in series.into_values() {
            if growth.first_unix_s < growth.last_unix_s
                && latest
                    .get(&growth.rule_id)
                    .is_none_or(|prior| prior.last_unix_s <= growth.last_unix_s)
            {
                latest.insert(growth.rule_id.clone(), growth);
            }
        }
        let mut list: Vec<RuleGrowth> = latest.into_values().collect();
        list.sort_by(|a, b| {
            b.growth_bytes
                .cmp(&a.growth_bytes)
                .then(a.rule_id.cmp(&b.rule_id))
        });
        Ok(list)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::StoreOptions;

    fn total(rule: &str, bytes: u64) -> RuleTotal {
        RuleTotal {
            comparison_key: Some("same".to_owned()),
            rule_id: rule.to_owned(),
            unit_bytes: bytes,
            units: 1,
            complete: true,
        }
    }

    #[test]
    fn partial_measurements_are_not_baselines() {
        let mut store = Store::open_in_memory(&StoreOptions::default()).unwrap();
        let mut partial = total("a", 0);
        partial.complete = false;
        store
            .record_rule_totals(0, InspectionSource::Manual, &[partial])
            .unwrap();
        store
            .record_rule_totals(3600, InspectionSource::Manual, &[total("a", 100)])
            .unwrap();
        assert_eq!(store.rule_growth(0, i64::MAX).unwrap().len(), 0);
        store
            .record_rule_totals(7200, InspectionSource::Manual, &[total("a", 108)])
            .unwrap();
        assert_eq!(store.rule_growth(0, i64::MAX).unwrap()[0].growth_bytes, 8);
    }

    #[test]
    fn one_record_each_hour_the_retention_bound_and_the_growth_order() {
        let mut store: Store = Store::open_in_memory(&StoreOptions::default()).unwrap();
        let start: i64 = 1_000_000;
        assert!(
            store
                .record_rule_totals(
                    start,
                    InspectionSource::Manual,
                    &[total("a", 100), total("b", 100), total("c", 50)]
                )
                .unwrap()
        );
        assert!(
            !store
                .record_rule_totals(
                    start + 1_800,
                    InspectionSource::Manual,
                    &[total("a", 9_999)]
                )
                .unwrap()
        );
        assert!(
            store
                .record_rule_totals(
                    start + RULE_TOTAL_INTERVAL_S,
                    InspectionSource::Manual,
                    &[total("a", 150), total("b", 400), total("c", 10)]
                )
                .unwrap()
        );
        let growth: Vec<RuleGrowth> = store.rule_growth(start, i64::MAX).unwrap();
        let order: Vec<(&str, i64)> = growth
            .iter()
            .map(|row| (row.rule_id.as_str(), row.growth_bytes))
            .collect();
        assert_eq!(order, [("b", 300), ("a", 50), ("c", -40)]);
        assert_eq!(store.rule_growth(start + 1, i64::MAX).unwrap().len(), 0);

        let late: i64 = start + RULE_TOTAL_INTERVAL_S + RULE_TOTAL_RETENTION_S + 1;
        assert!(
            store
                .record_rule_totals(late, InspectionSource::Manual, &[total("a", 1)])
                .unwrap()
        );
        assert_eq!(store.rule_growth(0, i64::MAX).unwrap().len(), 0);
        let rows: i64 = store
            .connection
            .query_row("SELECT count(*) FROM rule_total", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 1);
        let many: Vec<RuleTotal> = (0..=MAX_RULE_TOTALS)
            .map(|index| total(&format!("r{index}"), 1))
            .collect();
        assert!(matches!(
            store.record_rule_totals(
                late + RULE_TOTAL_INTERVAL_S,
                InspectionSource::Manual,
                &many
            ),
            Err(StoreError::BatchTooLarge { .. })
        ));
    }

    #[test]
    fn a_partial_latest_inspection_invalidates_an_earlier_growth_signal() {
        let mut store = Store::open_in_memory(&StoreOptions::default()).unwrap();
        store
            .record_rule_totals(0, InspectionSource::Manual, &[total("a", 10)])
            .unwrap();
        store
            .record_rule_totals(3600, InspectionSource::Manual, &[total("a", 100)])
            .unwrap();
        let mut partial = total("a", 1024);
        partial.complete = false;
        store
            .record_rule_totals(7200, InspectionSource::Manual, &[partial])
            .unwrap();
        assert_eq!(store.rule_growth(0, i64::MAX).unwrap(), []);
        store
            .record_rule_totals(10800, InspectionSource::Manual, &[total("a", 200)])
            .unwrap();
        assert_eq!(store.rule_growth(0, i64::MAX).unwrap(), []);
    }

    #[test]
    fn scheduled_and_manual_measurements_use_separate_clocks_and_series() {
        let mut store = Store::open_in_memory(&StoreOptions::default()).unwrap();
        for (at, source, bytes) in [
            (0, InspectionSource::Scheduled, 1),
            (0, InspectionSource::Manual, 8),
            (3600, InspectionSource::Manual, 10),
            (3600, InspectionSource::Scheduled, 1),
            (7200, InspectionSource::Manual, 11),
        ] {
            assert!(
                store
                    .record_rule_totals(at, source, &[total("a", bytes)])
                    .unwrap()
            );
        }
        assert_eq!(store.rule_growth(0, 3599).unwrap(), []);
        let scheduled = store.rule_growth(0, 3600).unwrap();
        assert_eq!(scheduled.len(), 1);
        assert_eq!(scheduled[0].source, InspectionSource::Scheduled);
        assert_eq!(scheduled[0].growth_bytes, 0);
        let manual = store.rule_growth(0, 7200).unwrap();
        assert_eq!(manual.len(), 1);
        assert_eq!(manual[0].source, InspectionSource::Manual);
        assert_eq!(manual[0].growth_bytes, 3);
    }

    #[test]
    fn an_empty_measurement_cannot_bridge_different_root_sets() {
        let mut store = Store::open_in_memory(&StoreOptions::default()).unwrap();
        for (at, key, bytes) in [
            (0, "a|private", 80),
            (3600, "b|empty", 0),
            (7200, "a|allocated", 120),
        ] {
            let mut reading = total("example", bytes);
            reading.units = u64::from(bytes != 0);
            reading.comparison_key = Some(key.to_owned());
            store
                .record_rule_totals(at, InspectionSource::Manual, &[reading])
                .unwrap();
            assert_eq!(store.rule_growth(0, at).unwrap(), []);
        }
    }

    #[test]
    fn changing_or_losing_the_scope_restarts_the_series() {
        let mut store = Store::open_in_memory(&StoreOptions::default()).unwrap();
        for (at, key, bytes, growth) in [
            (0, Some("a"), 10, None),
            (3600, Some("b"), 80, None),
            (7200, Some("a"), 120, None),
            (10800, Some("a"), 115, Some(-5)),
            (14400, None, 0, None),
            (18000, Some("a"), 140, None),
        ] {
            let mut reading = total("example", bytes);
            reading.comparison_key = key.map(str::to_owned);
            store
                .record_rule_totals(at, InspectionSource::Manual, &[reading])
                .unwrap();
            assert_eq!(
                store
                    .rule_growth(0, at)
                    .unwrap()
                    .first()
                    .map(|row| row.growth_bytes),
                growth
            );
        }
    }
}
