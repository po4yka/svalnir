use std::collections::BTreeMap;

use rusqlite::{OptionalExtension as _, TransactionBehavior, params};
use serde::Serialize;

use super::{Store, StoreError};

pub const RULE_TOTAL_INTERVAL_S: i64 = 3_600;
pub const RULE_TOTAL_RETENTION_S: i64 = 30 * 86_400;
pub const MAX_RULE_TOTALS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleTotal {
    pub rule_id: String,
    pub unit_bytes: u64,
    pub units: u64,
    pub complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleGrowth {
    pub rule_id: String,
    pub first_unix_s: i64,
    pub last_unix_s: i64,
    pub first_bytes: u64,
    pub last_bytes: u64,
    pub growth_bytes: i64,
    pub complete: bool,
}

fn stored(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn counter(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

impl Store {
    pub(crate) fn last_inspection_time(&self) -> Result<Option<i64>, StoreError> {
        Ok(self
            .connection
            .query_row("SELECT max(captured_unix_s) FROM rule_total", [], |row| {
                row.get(0)
            })?)
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "docs/RESOURCE_MODEL.md section 7 owns the contract"
    )]
    pub fn record_rule_totals(
        &mut self,
        captured_unix_s: i64,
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
        let newest: Option<i64> = transaction
            .query_row("SELECT max(captured_unix_s) FROM rule_total", [], |row| {
                row.get(0)
            })
            .optional()?
            .flatten();
        if newest
            .is_some_and(|newest| captured_unix_s < newest.saturating_add(RULE_TOTAL_INTERVAL_S))
        {
            return Ok(false);
        }
        {
            let mut statement = transaction.prepare_cached(
                "INSERT OR REPLACE INTO rule_total (rule_id, captured_unix_s, unit_bytes, units, \
                 complete) VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for total in totals {
                statement.execute(params![
                    total.rule_id,
                    captured_unix_s,
                    stored(total.unit_bytes),
                    stored(total.units),
                    i64::from(total.complete),
                ])?;
            }
        }
        transaction.execute(
            "DELETE FROM rule_total WHERE captured_unix_s < ?1",
            [captured_unix_s.saturating_sub(RULE_TOTAL_RETENTION_S)],
        )?;
        transaction.commit()?;
        Ok(true)
    }

    #[expect(
        clippy::missing_errors_doc,
        reason = "docs/RESOURCE_MODEL.md section 7 owns the contract"
    )]
    pub fn rule_growth(&self, from_unix_s: i64) -> Result<Vec<RuleGrowth>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT rule_id, captured_unix_s, unit_bytes, complete FROM rule_total \
             WHERE complete = 1 AND captured_unix_s >= ?1 ORDER BY rule_id, captured_unix_s",
        )?;
        let rows = statement.query_map([from_unix_s], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                counter(row.get(2)?),
                row.get::<_, i64>(3)? == 1,
            ))
        })?;
        let mut by_rule: BTreeMap<String, RuleGrowth> = BTreeMap::new();
        for row in rows {
            let (rule_id, captured, bytes, complete) = row?;
            by_rule
                .entry(rule_id.clone())
                .and_modify(|growth| {
                    growth.last_unix_s = captured;
                    growth.last_bytes = bytes;
                    growth.complete &= complete;
                })
                .or_insert(RuleGrowth {
                    rule_id,
                    first_unix_s: captured,
                    last_unix_s: captured,
                    first_bytes: bytes,
                    last_bytes: bytes,
                    growth_bytes: 0,
                    complete,
                });
        }
        let mut list: Vec<RuleGrowth> = by_rule
            .into_values()
            .filter(|growth| growth.last_unix_s > growth.first_unix_s)
            .map(|mut growth| {
                growth.growth_bytes =
                    i64::try_from(i128::from(growth.last_bytes) - i128::from(growth.first_bytes))
                        .unwrap_or(if growth.last_bytes > growth.first_bytes {
                            i64::MAX
                        } else {
                            i64::MIN
                        });
                growth
            })
            .collect();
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
        store.record_rule_totals(0, &[partial]).unwrap();
        store.record_rule_totals(3600, &[total("a", 100)]).unwrap();
        assert_eq!(store.rule_growth(0).unwrap().len(), 0);
        store.record_rule_totals(7200, &[total("a", 108)]).unwrap();
        assert_eq!(store.rule_growth(0).unwrap()[0].growth_bytes, 8);
    }

    #[test]
    fn one_record_each_hour_the_retention_bound_and_the_growth_order() {
        let mut store: Store = Store::open_in_memory(&StoreOptions::default()).unwrap();
        let start: i64 = 1_000_000;
        assert!(
            store
                .record_rule_totals(start, &[total("a", 100), total("b", 100), total("c", 50)])
                .unwrap()
        );
        assert!(
            !store
                .record_rule_totals(start + 1_800, &[total("a", 9_999)])
                .unwrap()
        );
        assert!(
            store
                .record_rule_totals(
                    start + RULE_TOTAL_INTERVAL_S,
                    &[total("a", 150), total("b", 400), total("c", 10)]
                )
                .unwrap()
        );
        let growth: Vec<RuleGrowth> = store.rule_growth(start).unwrap();
        let order: Vec<(&str, i64)> = growth
            .iter()
            .map(|row| (row.rule_id.as_str(), row.growth_bytes))
            .collect();
        assert_eq!(order, [("b", 300), ("a", 50), ("c", -40)]);
        assert_eq!(store.rule_growth(start + 1).unwrap().len(), 0);

        let late: i64 = start + RULE_TOTAL_INTERVAL_S + RULE_TOTAL_RETENTION_S + 1;
        assert!(store.record_rule_totals(late, &[total("a", 1)]).unwrap());
        assert_eq!(store.rule_growth(0).unwrap().len(), 0);
        let rows: i64 = store
            .connection
            .query_row("SELECT count(*) FROM rule_total", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 1);
        let many: Vec<RuleTotal> = (0..=MAX_RULE_TOTALS)
            .map(|index| total(&format!("r{index}"), 1))
            .collect();
        assert!(matches!(
            store.record_rule_totals(late + RULE_TOTAL_INTERVAL_S, &many),
            Err(StoreError::BatchTooLarge { .. })
        ));
    }
}
