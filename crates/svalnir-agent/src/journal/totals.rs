use std::collections::BTreeMap;

use rusqlite::{Connection, OptionalExtension as _, params};
use serde::Serialize;
use svalnir_core::action::{Operation, ResourceEffect, TargetEffect, counted_results};
use svalnir_core::id::TargetId;

use super::error::OperationJournalError;
use super::{OperationJournal, decode, row};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct EffectTotals {
    pub operations: u64,
    pub removed_bytes: u64,
    pub trashed_bytes: u64,
    pub unmeasured_results: u64,
    pub capacity_change_bytes: i64,
    pub capacity_observations: u64,
    pub not_established: u64,
}

impl EffectTotals {
    pub fn add(&mut self, other: &Self) {
        self.operations = self.operations.saturating_add(other.operations);
        self.removed_bytes = self.removed_bytes.saturating_add(other.removed_bytes);
        self.trashed_bytes = self.trashed_bytes.saturating_add(other.trashed_bytes);
        self.unmeasured_results = self
            .unmeasured_results
            .saturating_add(other.unmeasured_results);
        self.capacity_change_bytes = self
            .capacity_change_bytes
            .saturating_add(other.capacity_change_bytes);
        self.capacity_observations = self
            .capacity_observations
            .saturating_add(other.capacity_observations);
        self.not_established = self.not_established.saturating_add(other.not_established);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OperationTotals {
    pub action_class: String,
    pub year: i64,
    #[serde(flatten)]
    pub totals: EffectTotals,
}

type TotalsKey = (i64, String);

#[must_use]
pub fn civil_year(unix_seconds: i64) -> i64 {
    let days: i64 = unix_seconds.div_euclid(86_400) + 719_468;
    let era: i64 = days.div_euclid(146_097);
    let day_of_era: i64 = days - era * 146_097;
    let year_of_era: i64 =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year: i64 = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index: i64 = (5 * day_of_year + 2) / 153;
    let year: i64 = year_of_era + era * 400;
    if month_index >= 10 { year + 1 } else { year }
}

fn clamp(value: i128) -> i64 {
    i64::try_from(value).unwrap_or(if value < 0 { i64::MIN } else { i64::MAX })
}

fn charges(connection: &Connection, operation: &Operation) -> Option<BTreeMap<TargetId, u64>> {
    let content: String = connection
        .query_row(
            "SELECT content FROM plan WHERE plan_id = ?1",
            [operation.plan_id().as_str()],
            |row| row.get(0),
        )
        .optional()
        .ok()??;
    let plan: svalnir_core::action::Plan = super::durable::decode_plan(&content).ok()?;
    Some(
        plan.targets
            .iter()
            .filter_map(|target| {
                target
                    .binding
                    .charge()
                    .map(|charge| (target.target_id.clone(), charge.work_bytes.get()))
            })
            .collect(),
    )
}

fn operation_totals(
    connection: &Connection,
    seq: i64,
) -> Result<(TotalsKey, EffectTotals), OperationJournalError> {
    let operation: Operation = row::load_operation(connection, seq)?;
    let class: String = operation.steps().first().map_or_else(
        || "none".to_owned(),
        |step| step.action_class().as_str().to_owned(),
    );
    let year: i64 = civil_year(operation.admitted_at().unix_seconds());
    let mut totals: EffectTotals = EffectTotals {
        operations: 1,
        ..EffectTotals::default()
    };
    let plan_charges: Option<BTreeMap<TargetId, u64>> = charges(connection, &operation);
    let results = operation.target_results();
    for result in counted_results(&results) {
        let record: &svalnir_core::action::TargetResultRecord = result;
        if record.effect.is_indeterminate() {
            totals.not_established += 1;
        }
        let slot: &mut u64 = match record.effect {
            TargetEffect::Removed => &mut totals.removed_bytes,
            TargetEffect::Trashed => &mut totals.trashed_bytes,
            _ => continue,
        };
        match plan_charges
            .as_ref()
            .and_then(|charges| charges.get(&record.target_id))
        {
            Some(bytes) => *slot = slot.saturating_add(*bytes),
            None => totals.unmeasured_results += 1,
        }
    }
    let effects: Option<String> = connection
        .query_row(
            "SELECT content FROM operation_effect WHERE operation_seq = ?1",
            [seq],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(content) = effects {
        let effects: Vec<ResourceEffect> = decode("operation_effect", &content)?;
        for effect in effects {
            if let ResourceEffect::Capacity(capacity) = effect
                && let Some(delta) = capacity.delta()
            {
                totals.capacity_change_bytes = totals
                    .capacity_change_bytes
                    .saturating_add(clamp(delta.get()));
                totals.capacity_observations += 1;
            }
        }
    }
    Ok(((year, class), totals))
}

pub(super) fn fold_operation(
    connection: &Connection,
    plan_id: &str,
) -> Result<(), OperationJournalError> {
    let seq: Option<i64> = connection
        .query_row(
            "SELECT seq FROM operation WHERE plan_id = ?1",
            [plan_id],
            |row| row.get(0),
        )
        .optional()?;
    let Some(seq) = seq else {
        return Ok(());
    };
    let ((year, class), totals) = operation_totals(connection, seq)?;
    let mut stored: EffectTotals = read_folded(connection, year, &class)?.unwrap_or_default();
    stored.add(&totals);
    connection
        .prepare_cached(
            "INSERT INTO operation_totals (action_class, year, operations, removed_bytes, \
             trashed_bytes, unmeasured_results, capacity_change_bytes, capacity_observations, \
             not_established) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
             ON CONFLICT (action_class, year) DO UPDATE SET operations = excluded.operations, \
             removed_bytes = excluded.removed_bytes, trashed_bytes = excluded.trashed_bytes, \
             unmeasured_results = excluded.unmeasured_results, \
             capacity_change_bytes = excluded.capacity_change_bytes, \
             capacity_observations = excluded.capacity_observations, \
             not_established = excluded.not_established",
        )?
        .execute(params![
            class,
            year,
            stored_integer(stored.operations),
            stored_integer(stored.removed_bytes),
            stored_integer(stored.trashed_bytes),
            stored_integer(stored.unmeasured_results),
            stored.capacity_change_bytes,
            stored_integer(stored.capacity_observations),
            stored_integer(stored.not_established),
        ])?;
    Ok(())
}

fn stored_integer(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn counter(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

const FOLDED_COLUMNS: &str = "operations, removed_bytes, trashed_bytes, unmeasured_results, \
     capacity_change_bytes, capacity_observations, not_established";

fn totals_of_row(row: &rusqlite::Row<'_>, offset: usize) -> rusqlite::Result<EffectTotals> {
    Ok(EffectTotals {
        operations: counter(row.get(offset)?),
        removed_bytes: counter(row.get(offset + 1)?),
        trashed_bytes: counter(row.get(offset + 2)?),
        unmeasured_results: counter(row.get(offset + 3)?),
        capacity_change_bytes: row.get(offset + 4)?,
        capacity_observations: counter(row.get(offset + 5)?),
        not_established: counter(row.get(offset + 6)?),
    })
}

fn read_folded(
    connection: &Connection,
    year: i64,
    class: &str,
) -> Result<Option<EffectTotals>, OperationJournalError> {
    Ok(connection
        .query_row(
            &format!(
                "SELECT {FOLDED_COLUMNS} FROM operation_totals WHERE year = ?1 AND action_class = ?2"
            ),
            params![year, class],
            |row| totals_of_row(row, 0),
        )
        .optional()?)
}

impl OperationJournal {
    #[expect(
        clippy::missing_errors_doc,
        reason = "docs/ACTION_CONTRACTS.md section 12 owns the contract"
    )]
    pub fn operation_totals(&self) -> Result<Vec<OperationTotals>, OperationJournalError> {
        let transaction = self.read_transaction()?;
        let mut all: BTreeMap<TotalsKey, EffectTotals> = BTreeMap::new();
        {
            let mut statement = transaction.prepare(&format!(
                "SELECT year, action_class, {FOLDED_COLUMNS} FROM operation_totals"
            ))?;
            let rows = statement.query_map([], |row| {
                Ok(((row.get(0)?, row.get(1)?), totals_of_row(row, 2)?))
            })?;
            for folded in rows {
                let (key, totals): (TotalsKey, EffectTotals) = folded?;
                all.entry(key).or_default().add(&totals);
            }
        }
        let sequence: Vec<i64> = {
            let mut statement = transaction.prepare("SELECT seq FROM operation ORDER BY seq")?;
            let rows = statement.query_map([], |row| row.get(0))?;
            rows.collect::<Result<Vec<i64>, _>>()?
        };
        for seq in sequence {
            let (key, totals) = operation_totals(&transaction, seq)?;
            all.entry(key).or_default().add(&totals);
        }
        let mut list: Vec<OperationTotals> = all
            .into_iter()
            .map(|((year, action_class), totals)| OperationTotals {
                action_class,
                year,
                totals,
            })
            .collect();
        list.sort_by(|a, b| {
            b.year
                .cmp(&a.year)
                .then(a.action_class.cmp(&b.action_class))
        });
        Ok(list)
    }
}

#[cfg(test)]
mod tests {
    use super::civil_year;

    #[test]
    fn the_civil_year_of_a_unix_time() {
        assert_eq!(civil_year(0), 1970);
        assert_eq!(civil_year(-1), 1969);
        assert_eq!(civil_year(1_735_689_599), 2024);
        assert_eq!(civil_year(1_735_689_600), 2025);
        assert_eq!(civil_year(951_782_400), 2000);
        assert_eq!(civil_year(1_798_761_599), 2026);
    }
}
