use std::path::{Path, PathBuf};

use crate::actions::cleanup::CleanupSnapshot;
use crate::data::model::Loadable;
use crate::viz::ghost::growth_cells;
use crate::viz::led::LedField;

#[must_use]
pub fn reclaim_by_segment(
    paths: &[Option<PathBuf>],
    cleanup: &Loadable<CleanupSnapshot>,
) -> Vec<u64> {
    let (Loadable::Ready(snapshot) | Loadable::Stale(snapshot)) = cleanup else {
        return vec![0; paths.len()];
    };
    let units: Vec<(&Path, u64)> = snapshot
        .rules
        .iter()
        .flat_map(|rule| rule.units.iter())
        .filter(|unit| unit.counts_for_reclaim())
        .filter_map(|unit| Some((Path::new(&unit.path), unit.size?)))
        .collect();
    paths
        .iter()
        .map(|path| {
            path.as_deref().map_or(0, |segment| {
                units
                    .iter()
                    .filter(|(unit, _)| unit.starts_with(segment))
                    .map(|(_, bytes)| *bytes)
                    .fold(0_u64, u64::saturating_add)
            })
        })
        .collect()
}

pub fn apply_reclaim(field: &mut LedField, reclaim: &[u64], per_cell: u64) {
    for (segment, bytes) in field.segments.iter_mut().zip(reclaim) {
        segment.reclaim_cells = growth_cells(*bytes, per_cell, segment.rect.area());
    }
}

#[must_use]
pub fn reclaim_text(bytes: u64) -> Option<String> {
    (bytes > 0).then(|| {
        let (text, unit) = crate::ui::data_state::format_bytes(bytes);
        format!("{text} {unit} reclaimable (estimate)")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::cleanup::{SizeKind, UnitFacts, UnitRow};

    fn unit(path: &str, size: u64, kind: SizeKind, reason: Option<&str>) -> UnitRow {
        UnitRow {
            path: path.to_owned(),
            size: Some(size),
            size_kind: kind,
            partial: false,
            reason: reason.map(str::to_owned),
            exclude_path: None,
            worktree: None,
            facts: UnitFacts::default(),
        }
    }

    #[test]
    fn a_segment_counts_only_the_eligible_units_below_it() {
        let mut snapshot: CleanupSnapshot = crate::actions::fixture_cleanup::snapshot();
        snapshot.rules.truncate(1);
        snapshot.rules[0].units = vec![
            unit(
                "/Users/u/src/app/node_modules",
                300,
                SizeKind::PrivateAllocated,
                None,
            ),
            unit(
                "/Users/u/src/app/target",
                200,
                SizeKind::AllocatedUpperBound,
                None,
            ),
            unit(
                "/Users/u/src/app/.venv",
                900,
                SizeKind::PrivateAllocated,
                Some("activity_unknown"),
            ),
            unit(
                "/Users/u/Library/Caches/x",
                50,
                SizeKind::PrivateAllocated,
                None,
            ),
        ];
        let cleanup = Loadable::Ready(std::sync::Arc::new(snapshot));
        let paths = vec![
            Some(PathBuf::from("/Users/u/src")),
            Some(PathBuf::from("/Users/u/Documents")),
            None,
        ];
        assert_eq!(reclaim_by_segment(&paths, &cleanup), vec![500, 0, 0]);
        assert_eq!(
            reclaim_by_segment(&paths, &Loadable::Loading),
            vec![0, 0, 0]
        );
        assert_eq!(reclaim_text(0), None);
        assert!(reclaim_text(500).is_some_and(|text| text.ends_with("reclaimable (estimate)")));
    }
}
