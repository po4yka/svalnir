//! Pure grouping of the children of a scan root into chart segments.

use crate::data::model::{ChildSize, SizeMetric};

/// One segment of the breakdown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    /// The label.
    pub label: String,
    /// The size in the chosen metric.
    pub bytes: u64,
    /// Whether this is the "Other" remainder.
    pub is_other: bool,
    /// The index of the child in the input, for a child segment.
    pub source_index: Option<usize>,
    /// Whether the segment is a member of an open "Other" (`STOR-15`).
    pub in_other: bool,
}

/// The most members of an open "Other" that have a tile of their own.
pub const OPEN_OTHER_MEMBERS: usize = 24;

/// The breakdown with "Other" open (`STOR-15`): the segments of
/// [`breakdown`] with "Other" replaced by its members, the largest first, at
/// most [`OPEN_OTHER_MEMBERS`]; the rest stays in a smaller "Other". With no
/// "Other", the breakdown does not change.
#[must_use]
pub fn open_other(children: &[ChildSize], metric: SizeMetric, max_segments: usize) -> Vec<Segment> {
    let mut segments: Vec<Segment> = breakdown(children, metric, max_segments);
    if !segments.last().is_some_and(|segment| segment.is_other) {
        return segments;
    }
    segments.pop();
    let used: Vec<usize> = segments
        .iter()
        .filter_map(|segment| segment.source_index)
        .collect();
    let mut rest: Vec<usize> = (0..children.len())
        .filter(|index| !used.contains(index))
        .collect();
    rest.sort_by(|&a, &b| {
        children[b]
            .size(metric)
            .cmp(&children[a].size(metric))
            .then_with(|| children[a].name.cmp(&children[b].name))
    });
    let shown: usize = rest
        .iter()
        .take(OPEN_OTHER_MEMBERS)
        .filter(|&&index| children[index].size(metric) > 0)
        .count();
    for &index in &rest[..shown] {
        segments.push(Segment {
            label: children[index].name.clone(),
            bytes: children[index].size(metric),
            is_other: false,
            source_index: Some(index),
            in_other: true,
        });
    }
    let remaining: &[usize] = &rest[shown..];
    if !remaining.is_empty() {
        segments.push(Segment {
            label: format!("Other ({} items)", remaining.len()),
            bytes: remaining
                .iter()
                .map(|&index| children[index].size(metric))
                .fold(0_u64, u64::saturating_add),
            is_other: true,
            source_index: None,
            in_other: true,
        });
    }
    segments
}

/// The layout areas of `segments` with "Other" open: the members of "Other"
/// take two thirds of the chart, and the other segments one third, each
/// group in proportion to its sizes. `None` for each segment when no
/// segment is a member: the areas are the sizes.
#[must_use]
pub fn open_areas(segments: &[Segment]) -> Vec<Option<u64>> {
    let members: u128 = segments
        .iter()
        .filter(|segment| segment.in_other)
        .map(|segment| u128::from(segment.bytes))
        .sum();
    let others: u128 = segments
        .iter()
        .filter(|segment| !segment.in_other)
        .map(|segment| u128::from(segment.bytes))
        .sum();
    if members == 0 || others == 0 {
        return vec![None; segments.len()];
    }
    segments
        .iter()
        .map(|segment| {
            let bytes: u128 = u128::from(segment.bytes);
            let area: u128 = if segment.in_other {
                bytes * 2 * others / members
            } else {
                bytes
            };
            Some(u64::try_from(area).unwrap_or(u64::MAX))
        })
        .collect()
}

/// The default number of segments: seven children and "Other".
pub const DEFAULT_SEGMENTS: usize = 8;

/// Sorts the children by `metric` (largest first, ties by name), keeps the
/// `max_segments - 1` largest, and sums the rest into "Other (N items)".
/// A child of zero bytes is not a segment of its own; it counts in the N of
/// "Other". When only zero-byte children remain, "Other" has 0 bytes.
#[must_use]
pub fn breakdown(children: &[ChildSize], metric: SizeMetric, max_segments: usize) -> Vec<Segment> {
    let mut order: Vec<usize> = (0..children.len())
        .filter(|&index| children[index].size(metric) > 0)
        .collect();
    order.sort_by(|&a, &b| {
        children[b]
            .size(metric)
            .cmp(&children[a].size(metric))
            .then_with(|| children[a].name.cmp(&children[b].name))
    });
    let zero_count: usize = children.len() - order.len();
    let keep: usize = if order.len() + usize::from(zero_count > 0) <= max_segments {
        order.len()
    } else {
        max_segments.saturating_sub(1)
    };
    let mut segments: Vec<Segment> = order[..keep]
        .iter()
        .map(|&index| Segment {
            label: children[index].name.clone(),
            bytes: children[index].size(metric),
            is_other: false,
            source_index: Some(index),
            in_other: false,
        })
        .collect();
    let rest: &[usize] = &order[keep..];
    let rest_bytes: u64 = rest
        .iter()
        .map(|&index| children[index].size(metric))
        .fold(0_u64, u64::saturating_add);
    if rest_bytes > 0 || zero_count > 0 {
        segments.push(Segment {
            label: format!("Other ({} items)", rest.len() + zero_count),
            bytes: rest_bytes,
            is_other: true,
            source_index: None,
            in_other: false,
        });
    }
    segments
}

#[cfg(test)]
mod tests {
    use super::*;

    fn child(name: &str, allocated: u64) -> ChildSize {
        ChildSize {
            name: name.to_owned(),
            path: std::path::PathBuf::from(name),
            is_directory: true,
            logical: allocated / 2,
            allocated,
            entries: None,
            modified: None,
            category: None,
            group: None,
        }
    }

    #[test]
    fn zero_byte_children_do_not_vanish() {
        let children = vec![child("a", 100), child("z1", 0), child("z2", 0)];
        let segments = breakdown(&children, SizeMetric::Allocated, DEFAULT_SEGMENTS);
        assert_eq!(segments.len(), 2);
        assert_eq!(segments[1].label, "Other (2 items)");
        assert_eq!(segments[1].bytes, 0);
        assert!(segments[1].is_other);
    }

    #[test]
    fn sorted_with_other_remainder() {
        let children: Vec<ChildSize> = (1..=10_u64)
            .map(|n| child(&format!("c{n:02}"), n * 100))
            .chain([child("zero", 0)])
            .collect();
        let segments = breakdown(&children, SizeMetric::Allocated, 8);
        assert_eq!(segments.len(), 8);
        assert_eq!(segments[0].label, "c10");
        assert_eq!(segments[6].label, "c04");
        let other = &segments[7];
        assert!(other.is_other);
        assert_eq!(other.bytes, (1 + 2 + 3) * 100);
        assert_eq!(other.label, "Other (4 items)");
        let sum: u64 = segments.iter().map(|s| s.bytes).sum();
        assert_eq!(sum, 5500);
    }

    #[test]
    fn few_children_have_no_other() {
        let children = [child("b", 10), child("a", 10), child("c", 30)];
        let segments = breakdown(&children, SizeMetric::Allocated, 8);
        let labels: Vec<&str> = segments.iter().map(|s| s.label.as_str()).collect();
        assert_eq!(labels, ["c", "a", "b"]);
        assert!(segments.iter().all(|s| !s.is_other));
    }

    #[test]
    fn all_zero_is_one_empty_other_segment() {
        let children = [child("a", 0), child("b", 0)];
        let segments = breakdown(&children, SizeMetric::Allocated, 8);
        assert_eq!(segments.len(), 1);
        assert_eq!(segments[0].label, "Other (2 items)");
        assert_eq!(segments[0].bytes, 0);
    }

    #[test]
    fn metric_selects_the_size() {
        let children = [child("a", 100), child("b", 10)];
        let segments = breakdown(&children, SizeMetric::Logical, 8);
        assert_eq!(segments[0].bytes, 50);
    }

    #[test]
    fn an_open_other_shows_its_members_and_their_areas_take_two_thirds() {
        let children: Vec<ChildSize> = (0..12_u64)
            .map(|index| child(&format!("c{index:02}"), 1_000 - index * 10))
            .collect();
        let closed = breakdown(&children, SizeMetric::Allocated, 8);
        assert!(closed.last().unwrap().is_other);
        let open = open_other(&children, SizeMetric::Allocated, 8);
        assert_eq!(open.len(), 12);
        assert!(open[..7].iter().all(|segment| !segment.in_other));
        assert!(
            open[7..]
                .iter()
                .all(|segment| segment.in_other && !segment.is_other)
        );
        let total: u64 = open.iter().map(|segment| segment.bytes).sum();
        assert_eq!(
            total,
            closed.iter().map(|segment| segment.bytes).sum::<u64>()
        );
        let areas: Vec<u64> = open_areas(&open).into_iter().map(Option::unwrap).collect();
        let member_area: u64 = areas[7..].iter().sum();
        let other_area: u64 = areas[..7].iter().sum();
        assert!(
            member_area.abs_diff(other_area * 2) <= 5,
            "{member_area} {other_area}"
        );
        // With no "Other", nothing opens.
        let few = &children[..3];
        assert_eq!(
            open_other(few, SizeMetric::Allocated, 8),
            breakdown(few, SizeMetric::Allocated, 8)
        );
        assert!(
            open_areas(&breakdown(few, SizeMetric::Allocated, 8))
                .iter()
                .all(Option::is_none)
        );
    }

    #[test]
    fn an_open_other_with_many_members_keeps_a_smaller_other() {
        let children: Vec<ChildSize> = (0..50_u64)
            .map(|index| child(&format!("c{index:02}"), 5_000 - index * 10))
            .collect();
        let open = open_other(&children, SizeMetric::Allocated, 8);
        assert_eq!(open.len(), 7 + OPEN_OTHER_MEMBERS + 1);
        let last = open.last().unwrap();
        assert!(last.is_other && last.in_other);
        assert_eq!(
            last.label,
            format!("Other ({} items)", 50 - 7 - OPEN_OTHER_MEMBERS)
        );
    }
}
