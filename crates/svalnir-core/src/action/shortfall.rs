use serde::Serialize;

use super::outcome::AfterSampleState;
use crate::quantity::{ByteDelta, Bytes};

pub const SHORTFALL_STATEMENT: &str = "A hint, not a result: the available capacity grew by less than a quarter of the removed bytes. These are likely causes that Svalnir can read; none of them is proven.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotEvidence {
    Listed(u64),
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "cause", rename_all = "snake_case")]
pub enum ShortfallCause {
    LocalSnapshots { count: u64 },
    LocalSnapshotsUnknown,
    NotSettled,
    OtherWrites,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CapacityShortfall {
    pub removed_bytes: Bytes,
    pub observed_change: ByteDelta,
    pub causes: Vec<ShortfallCause>,
    pub statement: &'static str,
}

#[must_use]
pub fn capacity_shortfall(
    removed: Bytes,
    change: Option<ByteDelta>,
    after_sample: AfterSampleState,
    snapshots: SnapshotEvidence,
) -> Option<CapacityShortfall> {
    let change: ByteDelta = change?;
    if removed.get() == 0 {
        return None;
    }
    let quarter: i128 = i128::from(removed.get().div_ceil(4));
    if change.get() >= quarter {
        return None;
    }
    let mut causes: Vec<ShortfallCause> = Vec::new();
    match snapshots {
        SnapshotEvidence::Listed(0) => {}
        SnapshotEvidence::Listed(count) => causes.push(ShortfallCause::LocalSnapshots { count }),
        SnapshotEvidence::Unknown => causes.push(ShortfallCause::LocalSnapshotsUnknown),
    }
    if !matches!(after_sample, AfterSampleState::Settled) {
        causes.push(ShortfallCause::NotSettled);
    }
    causes.push(ShortfallCause::OtherWrites);
    Some(CapacityShortfall {
        removed_bytes: removed,
        observed_change: change,
        causes,
        statement: SHORTFALL_STATEMENT,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;

    fn hint(
        removed: u64,
        change: Option<i128>,
        snapshots: SnapshotEvidence,
    ) -> Option<CapacityShortfall> {
        capacity_shortfall(
            Bytes::new(removed),
            change.map(|change| ByteDelta::new(change).unwrap()),
            AfterSampleState::Settled,
            snapshots,
        )
    }

    #[test]
    fn the_hint_is_given_only_below_a_quarter_of_the_removed_bytes() {
        let quarter: i128 = i128::from(GIB / 4);
        for change in [quarter - 1, 0, -quarter] {
            let given = hint(GIB, Some(change), SnapshotEvidence::Listed(0)).unwrap();
            assert_eq!(given.removed_bytes, Bytes::new(GIB));
            assert_eq!(given.observed_change, ByteDelta::new(change).unwrap());
            assert_eq!(given.causes, [ShortfallCause::OtherWrites]);
            assert_eq!(given.statement, SHORTFALL_STATEMENT);
        }
        for change in [quarter, quarter + 1, i128::from(GIB)] {
            assert_eq!(hint(GIB, Some(change), SnapshotEvidence::Listed(0)), None);
        }
        assert_eq!(hint(0, Some(-5), SnapshotEvidence::Unknown), None);
        assert_eq!(hint(GIB, None, SnapshotEvidence::Unknown), None);
        assert!(hint(3, Some(0), SnapshotEvidence::Listed(0)).is_some());
        assert_eq!(hint(3, Some(1), SnapshotEvidence::Listed(0)), None);
    }

    #[test]
    fn the_causes_name_the_snapshots_and_a_sample_that_did_not_settle() {
        let listed = hint(GIB, Some(0), SnapshotEvidence::Listed(3)).unwrap();
        assert_eq!(
            listed.causes,
            [
                ShortfallCause::LocalSnapshots { count: 3 },
                ShortfallCause::OtherWrites
            ]
        );
        let unknown = capacity_shortfall(
            Bytes::new(GIB),
            Some(ByteDelta::ZERO),
            AfterSampleState::NotSettled,
            SnapshotEvidence::Unknown,
        )
        .unwrap();
        assert_eq!(
            unknown.causes,
            [
                ShortfallCause::LocalSnapshotsUnknown,
                ShortfallCause::NotSettled,
                ShortfallCause::OtherWrites
            ]
        );
        assert_eq!(
            serde_json::to_value(unknown.causes[0]).unwrap()["cause"],
            "local_snapshots_unknown"
        );
    }
}
