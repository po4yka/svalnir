//! The storage categories of a scan as chart items: the cell band of
//! Overview, the volume strip and the category chart of Storage
//! (`DESIGN.md` section 5, "Cell band"; `docs/RESOURCE_MODEL.md` section 8,
//! "Storage categories").

use crate::{
    data::model::{CategoryOrigin, CategoryRow, CategoryView, SizeMetric},
    theme::palette::{neutral_color, storage_category_color},
    viz::storage_layouts::ChartItem,
};
use gpui_kit::Hsla;
use std::time::{Duration, SystemTime};

/// The label of the part of the used space that the scan did not count.
pub const NOT_SCANNED: &str = "Not scanned";

/// The chart items of `rows` in the order of the category list, in
/// `metric`, with the palette color of each category. A category with no
/// bytes has no item.
#[must_use]
pub fn category_items(rows: &[CategoryRow], metric: SizeMetric, dark: bool) -> Vec<ChartItem> {
    rows.iter()
        .filter(|row| row.size(metric) > 0)
        .map(|row| ChartItem {
            label: row.category.display_name().to_owned(),
            bytes: row.size(metric),
            color: Hsla::from(storage_category_color(row.category, dark)),
            activatable: false,
            inert: false,
            density: None,
            change: None,
            area: None,
        })
        .collect()
}

/// The items of a volume chart: the allocated size of each category of
/// `view`, then "Not scanned" for the used space that the scan did not
/// count. The sum of the items is `used`. When the scan counted more than
/// the volume uses now (files were removed after the scan), each category
/// is scaled down to fit and the second value is `true`.
#[must_use]
pub fn volume_items(view: &CategoryView, used: u64, dark: bool) -> (Vec<ChartItem>, bool) {
    let mut items: Vec<ChartItem> = category_items(&view.rows, SizeMetric::Allocated, dark);
    let counted: u64 = items
        .iter()
        .map(|item| item.bytes)
        .fold(0, u64::saturating_add);
    if counted > used {
        let mut shown: u64 = 0;
        for item in &mut items {
            item.bytes =
                u64::try_from(u128::from(item.bytes) * u128::from(used) / u128::from(counted))
                    .unwrap_or(u64::MAX);
            shown = shown.saturating_add(item.bytes);
        }
        // The rounding remainder goes to the largest item, so the sum is
        // `used` exactly.
        if let Some(largest) = items.iter_mut().max_by_key(|item| item.bytes) {
            largest.bytes = largest.bytes.saturating_add(used.saturating_sub(shown));
        }
        items.retain(|item| item.bytes > 0);
        return (items, true);
    }
    let rest: u64 = used - counted;
    if rest > 0 {
        items.push(ChartItem {
            label: NOT_SCANNED.to_owned(),
            bytes: rest,
            color: Hsla::from(neutral_color(dark)),
            activatable: false,
            inert: true,
            density: None,
            change: None,
            area: None,
        });
    }
    (items, false)
}

/// The age of a scan for a person: "just now", "12 min ago", "5 h ago", or
/// "2 d ago".
#[must_use]
pub fn age_text(age: Duration) -> String {
    let seconds: u64 = age.as_secs();
    match seconds {
        0..60 => crate::ui::data_state::format_age(age),
        60..3_600 => format!("{} min ago", seconds / 60),
        3_600..172_800 => format!("{} h ago", seconds / 3_600),
        _ => format!("{} d ago", seconds / 86_400),
    }
}

/// The sentence that states where the categories come from and how old they
/// are. A saved scan makes no fresh claim: the sentence says that the
/// files can be different now.
#[must_use]
pub fn provenance_text(view: &CategoryView, now: SystemTime) -> String {
    let age: String = now
        .duration_since(view.finished_at)
        .map_or_else(|_| "of no known age".to_owned(), age_text);
    let partial: &str = if view.complete {
        ""
    } else {
        " The scan is partial."
    };
    match &view.origin {
        CategoryOrigin::ThisWindow => format!(
            "Categories of the scan of {} in this window, {age}.{partial}",
            view.root.display()
        ),
        CategoryOrigin::SavedScan { scan_id } => format!(
            "Categories of a saved scan of {}, {age} (scan ID {scan_id}). The files can be different now.{partial}",
            view.root.display()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::fixture::fixture_categories;
    use std::path::PathBuf;
    use svalnir_core::storage::StorageCategory;

    fn view(rows: Vec<CategoryRow>, origin: CategoryOrigin) -> CategoryView {
        CategoryView {
            rows,
            root: PathBuf::from("/Users/ada"),
            finished_at: SystemTime::UNIX_EPOCH,
            origin,
            complete: true,
        }
    }

    #[test]
    fn items_follow_the_list_order_with_the_palette_and_skip_empty_categories() {
        let rows: Vec<CategoryRow> = fixture_categories(1_000_000, 1_000_000);
        let items: Vec<ChartItem> = category_items(&rows, SizeMetric::Allocated, true);
        // The fixture has no bytes in `system`.
        assert_eq!(items.len(), 11);
        assert!(!items.iter().any(|item| item.label == "System"));
        let names: Vec<&str> = items.iter().map(|item| item.label.as_str()).collect();
        let expected: Vec<&str> = StorageCategory::ALL
            .iter()
            .filter(|category| **category != StorageCategory::System)
            .map(|category| category.display_name())
            .collect();
        assert_eq!(names, expected);
        assert_eq!(
            items[0].color,
            Hsla::from(storage_category_color(StorageCategory::Applications, true))
        );
        assert_eq!(items[9].color, Hsla::from(neutral_color(true)));
    }

    #[test]
    fn a_volume_chart_adds_the_used_space_that_the_scan_did_not_count() {
        let rows: Vec<CategoryRow> = fixture_categories(600, 700);
        let (items, scaled) = volume_items(&view(rows, CategoryOrigin::ThisWindow), 1_000, false);
        assert!(!scaled);
        let last: &ChartItem = items.last().unwrap();
        assert_eq!(last.label, NOT_SCANNED);
        assert_eq!(last.bytes, 400);
        assert!(last.inert);
        assert_eq!(items.iter().map(|item| item.bytes).sum::<u64>(), 1_000);
    }

    #[test]
    fn a_scan_larger_than_the_used_space_is_scaled_to_fit() {
        let rows: Vec<CategoryRow> = fixture_categories(3_000, 3_000);
        let (items, scaled) = volume_items(&view(rows, CategoryOrigin::ThisWindow), 1_000, true);
        assert!(scaled);
        assert!(!items.iter().any(|item| item.label == NOT_SCANNED));
        assert_eq!(items.iter().map(|item| item.bytes).sum::<u64>(), 1_000);
    }

    #[test]
    fn a_saved_scan_states_its_age_and_makes_no_fresh_claim() {
        let saved = view(
            fixture_categories(10, 10),
            CategoryOrigin::SavedScan {
                scan_id: "scan_1".to_owned(),
            },
        );
        let now: SystemTime = SystemTime::UNIX_EPOCH + Duration::from_mins(2 * 1_440 + 1);
        let text: String = provenance_text(&saved, now);
        assert!(text.contains("(scan ID scan_1)"), "{text}");
        assert!(text.contains("2 d ago"), "{text}");
        assert!(text.contains("The files can be different now."), "{text}");
        let window = view(fixture_categories(10, 10), CategoryOrigin::ThisWindow);
        let text: String =
            provenance_text(&window, SystemTime::UNIX_EPOCH + Duration::from_secs(300));
        assert!(text.contains("in this window, 5 min ago"), "{text}");
    }

    #[test]
    fn the_age_has_one_unit() {
        assert_eq!(age_text(Duration::from_secs(1)), "just now");
        assert_eq!(age_text(Duration::from_secs(600)), "10 min ago");
        assert_eq!(age_text(Duration::from_hours(5)), "5 h ago");
        assert_eq!(age_text(Duration::from_hours(72)), "3 d ago");
    }
}
