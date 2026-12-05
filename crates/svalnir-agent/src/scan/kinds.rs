use svalnir_core::quantity::{Bytes, EntryCount};
use svalnir_core::storage::PersonalKind;

use super::model::{KindBreakdown, KindSum, KindTotal, KindUnavailable, LargeFile};
use super::top::{Rank, TopList};

#[derive(Clone)]
struct KindRow {
    logical: Bytes,
    allocated: Bytes,
    files: u64,
    largest: TopList<LargeFile>,
}

#[derive(Clone)]
pub(super) struct KindTally {
    rows: Vec<KindRow>,
    overflow: bool,
}

impl KindTally {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            rows: PersonalKind::ALL
                .iter()
                .map(|_| KindRow {
                    logical: Bytes::ZERO,
                    allocated: Bytes::ZERO,
                    files: 0,
                    largest: TopList::new(limit),
                })
                .collect(),
            overflow: false,
        }
    }

    fn row(&mut self, kind: PersonalKind) -> Option<&mut KindRow> {
        let index: usize = PersonalKind::ALL.iter().position(|item| *item == kind)?;
        self.rows.get_mut(index)
    }

    pub(super) fn add(
        &mut self,
        kind: PersonalKind,
        rank: Rank,
        path: &[u8],
        file: impl FnOnce() -> Option<LargeFile>,
    ) {
        let (allocated, logical) = rank;
        let Some(row) = self.row(kind) else {
            return;
        };
        let sums = (
            row.logical.checked_add(logical),
            row.allocated.checked_add(allocated),
        );
        let (Some(new_logical), Some(new_allocated)) = sums else {
            self.overflow = true;
            return;
        };
        row.logical = new_logical;
        row.allocated = new_allocated;
        row.files = row.files.saturating_add(1);
        if row.largest.admits(rank, path)
            && let Some(file) = file()
        {
            row.largest.offer(file);
        }
    }

    pub(super) fn sums(&self) -> Option<Vec<KindSum>> {
        (!self.overflow).then(|| {
            PersonalKind::ALL
                .iter()
                .zip(&self.rows)
                .map(|(kind, row)| KindSum {
                    kind: *kind,
                    logical_bytes: row.logical,
                    allocated_bytes: row.allocated,
                    files: EntryCount::new(row.files),
                })
                .collect()
        })
    }

    pub(super) fn add_sum(&mut self, sum: &KindSum) {
        let Some(row) = self.row(sum.kind) else {
            return;
        };
        match (
            row.logical.checked_add(sum.logical_bytes),
            row.allocated.checked_add(sum.allocated_bytes),
        ) {
            (Some(logical), Some(allocated)) => {
                row.logical = logical;
                row.allocated = allocated;
                row.files = row.files.saturating_add(sum.files.get());
            }
            _ => self.overflow = true,
        }
    }

    pub(super) fn offer_listed(&mut self, kind: PersonalKind, file: LargeFile) {
        if let Some(row) = self.row(kind) {
            row.largest.offer(file);
        }
    }

    pub(super) fn finish(self) -> KindBreakdown {
        if self.overflow {
            return KindBreakdown::Unavailable {
                cause: KindUnavailable::Overflow,
            };
        }
        let totals: Vec<KindTotal> = PersonalKind::ALL
            .iter()
            .zip(self.rows)
            .map(|(kind, row)| {
                let largest: Vec<LargeFile> = row.largest.into_largest_first();
                let listed: u64 = u64::try_from(largest.len()).unwrap_or(u64::MAX);
                KindTotal {
                    kind: *kind,
                    logical_bytes: row.logical,
                    allocated_bytes: row.allocated,
                    files: EntryCount::new(row.files),
                    largest,
                    largest_omitted: EntryCount::new(row.files.saturating_sub(listed)),
                }
            })
            .collect();
        KindBreakdown::Available { totals }
    }
}
