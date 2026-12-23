//! Window tests of the Storage work of Milestone 4: a folder from the
//! directory index (`SCAN-07`), the provisional note (`SCAN-06`), the stale
//! marks and the new measurement after an operation (`STOR-14`), the open
//! "Other" (`STOR-15`), and the folder table (`STOR-09`). Each test uses the
//! fixture source and touches no file of the user.

#![expect(clippy::expect_used, reason = "test code fails by panicking")]

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use gpui_kit::{
    AppContext as _, Entity, TestAppContext, VisualTestContext, test::TestWindowExt as _,
};
use svalnir_agent::scan::CancellationToken;
use svalnir_gui::data::DataSource;
use svalnir_gui::data::fixture::{FixtureScenario, FixtureSource};
use svalnir_gui::data::model::{ScanProgress, ScanState, ScanSummary};
use svalnir_gui::data::store::AppModel;
use svalnir_gui::screens::storage::StorageScreen;
use svalnir_gui::screens::storage::table::TableColumn;
use svalnir_gui::viz::storage_layouts::StorageLayout;

const GB: u64 = 1_000_000_000;

struct Scanned {
    screen: Entity<StorageScreen>,
    model: Entity<AppModel>,
    source: Arc<FixtureSource>,
    vcx: VisualTestContext,
    root: PathBuf,
}

fn scanned(reduce: bool, cx: &mut TestAppContext) -> Scanned {
    cx.update(gpui_kit::init);
    cx.update(|cx| cx.set_reduce_motion(reduce));
    let source: Arc<FixtureSource> = Arc::new(FixtureSource::new(FixtureScenario::Healthy));
    let data: Arc<dyn DataSource> = Arc::clone(&source) as Arc<dyn DataSource>;
    let model: Entity<AppModel> = cx.new(|cx| AppModel::new(data, cx));
    cx.run_until_parked();
    let (screen, vcx) = cx.add_window_view(|_, cx| StorageScreen::new(model.clone(), cx));
    let mut vcx = vcx.clone();
    screen.update(&mut vcx, |screen, cx| screen.pop_to(0, cx));
    vcx.run_until_parked();
    let root: PathBuf = model
        .read_with(&vcx, |model, _| model.default_scan_root())
        .expect("a fixture root");
    Scanned {
        screen,
        model,
        source,
        vcx,
        root,
    }
}

fn done(scanned: &Scanned) -> Arc<ScanSummary> {
    let state: ScanState = scanned
        .model
        .read_with(&scanned.vcx, |model, _| model.scan.clone());
    match state {
        ScanState::Done(summary) => Some(summary),
        _ => None,
    }
    .expect("the scan is done")
}

fn label(scanned: &mut Scanned, id: &'static str) -> Option<String> {
    scanned.vcx.update(|window, cx| {
        window.render_frame(cx);
        window
            .try_find(id)
            .map(|node| node.label().unwrap_or_default().to_owned())
    })
}

fn click(scanned: &mut Scanned, id: &'static str) {
    scanned.vcx.update(|window, cx| {
        window.render_frame(cx);
        window.click(id, cx);
    });
    scanned.vcx.run_until_parked();
}

#[gpui_kit::test]
fn a_folder_opens_from_the_index_with_no_new_scan(cx: &mut TestAppContext) {
    let mut scanned: Scanned = scanned(true, cx);
    let base: Arc<ScanSummary> = done(&scanned);
    assert_eq!(base.index_position, Some(0));
    let library: PathBuf = scanned.root.join("Library");
    let screen = scanned.screen.clone();
    screen.update(&mut scanned.vcx, |screen, cx| {
        screen.push(library.clone(), cx);
    });
    // No scan runs: the folder shows at once.
    let folder: Arc<ScanSummary> = done(&scanned);
    assert_eq!(folder.root, library);
    assert!(folder.from_index());
    let names: Vec<&str> = folder
        .children
        .iter()
        .map(|child| child.name.as_str())
        .collect();
    assert!(names.contains(&"Containers"), "{names:?}");
    assert!(names.contains(&"Files in this folder (9)"), "{names:?}");
    assert!(names.contains(&"Folders not in the index (1)"), "{names:?}");
    let caption: String = label(&mut scanned, "scan-from-index").expect("the caption");
    assert!(
        caption.starts_with("From the index of the scan of"),
        "{caption}"
    );

    // Back to the root: the summary of the scan, with no scan.
    screen.update(&mut scanned.vcx, |screen, cx| screen.pop_to(0, cx));
    assert!(Arc::ptr_eq(&done(&scanned), &base));

    // A folder that the index has no record of is scanned, and the screen
    // says why.
    let missing: PathBuf = scanned.root.join("Library/Containers/missing");
    screen.update(&mut scanned.vcx, |screen, cx| {
        screen.push(missing.clone(), cx);
    });
    let (state, notice) = scanned.model.read_with(&scanned.vcx, |model, _| {
        (model.scan.clone(), model.index_notice.clone())
    });
    assert!(matches!(state, ScanState::Running { .. }), "{state:?}");
    assert!(
        notice
            .expect("the notice")
            .contains("has no record of this folder")
    );
    scanned.vcx.run_until_parked();
    assert_eq!(done(&scanned).root, missing);
}

#[test]
fn the_fixture_scan_gives_a_provisional_note_with_its_open_regions() {
    let source = FixtureSource::new(FixtureScenario::Healthy);
    let seen: Mutex<Vec<ScanProgress>> = Mutex::new(Vec::new());
    let root = PathBuf::from("/fixture-home");
    source
        .scan(&root, &CancellationToken::new(), &|progress| {
            seen.lock().unwrap().push(progress);
        })
        .unwrap();
    let seen = seen.into_inner().unwrap();
    assert!(seen.first().unwrap().provisional.is_none());
    let note = seen.last().unwrap().provisional.clone().expect("a note");
    assert_eq!(note.open_count, 37);
    assert_eq!(note.open.len(), 8);
    assert!(note.open[0].starts_with(root.join("Library/Containers")));
}

#[gpui_kit::test]
fn an_operation_marks_its_children_and_measures_only_them_again(cx: &mut TestAppContext) {
    let mut scanned: Scanned = scanned(true, cx);
    let before: Arc<ScanSummary> = done(&scanned);
    let developer: PathBuf = scanned.root.join("Developer");
    let item: PathBuf = scanned.root.join("item-03");
    let old_developer: u64 = before
        .children
        .iter()
        .find(|child| child.path == developer)
        .unwrap()
        .allocated;
    let old_item: u64 = before
        .children
        .iter()
        .find(|child| child.path == item)
        .unwrap()
        .allocated;
    let stale: BTreeSet<PathBuf> = BTreeSet::from([developer.clone(), item.clone()]);
    let model = scanned.model.clone();
    model.update(&mut scanned.vcx, |model, cx| {
        model.mark_children_stale(&stale, cx);
    });
    assert_eq!(done(&scanned).stale, stale);
    let legend: Vec<String> = (0..8)
        .filter_map(|index| {
            let id: &'static str =
                Box::leak(format!("storage-legend-row-{index}").into_boxed_str());
            label(&mut scanned, id)
        })
        .collect();
    assert!(
        legend.iter().any(|row| row.contains("Developer · changed")),
        "{legend:?}"
    );
    scanned.vcx.run_until_parked();

    assert_eq!(
        scanned.source.measured_children(),
        vec![developer.clone(), item.clone()]
    );
    let after: Arc<ScanSummary> = done(&scanned);
    assert!(after.stale.is_empty());
    assert_eq!(after.remeasured, stale);
    let new_developer: u64 = after
        .children
        .iter()
        .find(|child| child.path == developer)
        .unwrap()
        .allocated;
    assert_eq!(new_developer, (482 * GB / 10 + GB / 100) / 3);
    assert!(after.children.iter().all(|child| child.path != item));
    assert_eq!(
        after.total_allocated,
        before.total_allocated - old_developer - old_item + new_developer
    );
    let row: String = label(&mut scanned, "folder-table-row-0").unwrap();
    assert_ne!(row, "");
}

#[gpui_kit::test]
fn all_batches_finish_and_scan_wide_views_wait_for_rescan(cx: &mut TestAppContext) {
    let mut scanned = scanned(true, cx);
    let stale: BTreeSet<PathBuf> = done(&scanned)
        .children
        .iter()
        .map(|row| row.path.clone())
        .collect();
    assert!(stale.len() > 16);
    let model = scanned.model.clone();
    model.update(&mut scanned.vcx, |model, cx| {
        model.mark_children_stale(&stale, cx);
    });
    scanned.vcx.run_until_parked();
    assert_eq!(
        scanned.source.measured_children(),
        stale.iter().cloned().collect::<Vec<_>>()
    );
    let after = done(&scanned);
    assert!(after.stale.is_empty());
    assert_eq!(after.remeasured, stale);
    assert!(after.largest_files.is_empty() && after.largest_directories.is_empty());
    assert!(after.kinds.is_none());
    assert!(
        model
            .read_with(&scanned.vcx, |model, _| model.storage_categories())
            .is_none()
    );
    assert!(label(&mut scanned, "storage-rescan-after-operation").is_some());
    let changed = scanned.root.join("Library");
    model.update(&mut scanned.vcx, |model, cx| {
        assert!(!model.open_from_index(&changed, cx));
    });
}

#[gpui_kit::test]
fn other_opens_in_the_tiles_layout_and_closes_again(cx: &mut TestAppContext) {
    let mut scanned: Scanned = scanned(true, cx);
    let screen = scanned.screen.clone();
    screen.update(&mut scanned.vcx, |screen, cx| {
        screen.set_layout(StorageLayout::Tiles, cx);
    });
    scanned.vcx.run_until_parked();
    let other: String = label(&mut scanned, "storage-legend-row-7").unwrap();
    assert!(other.contains("Other (12 items)"), "{other}");
    click(&mut scanned, "storage-legend-row-7-button");
    assert!(screen.read_with(&scanned.vcx, |screen, _| screen.other_open()));
    // The members have legend rows of their own.
    let member: String = label(&mut scanned, "storage-legend-row-7").unwrap();
    assert!(member.contains("item-"), "{member}");
    assert!(label(&mut scanned, "storage-legend-row-18").is_some());
    assert!(label(&mut scanned, "storage-close-other").is_some());
    screen.update(&mut scanned.vcx, StorageScreen::close_other);
    assert!(!screen.read_with(&scanned.vcx, |screen, _| screen.other_open()));
    screen.update(&mut scanned.vcx, |screen, cx| {
        screen.set_layout(StorageLayout::Ring, cx);
    });
    scanned.vcx.run_until_parked();
    assert!(label(&mut scanned, "storage-legend-row-7").is_some());
    assert!(label(&mut scanned, "storage-legend-row-7-button").is_none());
    assert!(!screen.read_with(&scanned.vcx, |screen, _| screen.other_open()));
}

#[gpui_kit::test]
fn with_reduce_motion_the_open_other_fills_at_once(cx: &mut TestAppContext) {
    let mut scanned: Scanned = scanned(true, cx);
    let screen = scanned.screen.clone();
    screen.update(&mut scanned.vcx, |screen, cx| {
        screen.set_layout(StorageLayout::Tiles, cx);
    });
    scanned.vcx.run_until_parked();
    click(&mut scanned, "storage-legend-row-7-button");
    assert!(screen.read_with(&scanned.vcx, |screen, _| screen.other_open()));
    assert!(label(&mut scanned, "storage-legend-row-7").is_some());
    let fill: f32 = screen.read_with(&scanned.vcx, |screen, _| screen.chart_fill());
    assert!((fill - 1.0).abs() < f32::EPSILON, "{fill}");
}

#[gpui_kit::test]
fn the_folder_table_sorts_and_opens_the_selected_folder(cx: &mut TestAppContext) {
    let mut scanned: Scanned = scanned(true, cx);
    let first: String = label(&mut scanned, "folder-table-row-0").unwrap();
    assert!(first.starts_with("Pictures:"), "{first}");
    let count: String = label(&mut scanned, "folder-table-count").unwrap();
    assert!(count.starts_with("19 of 19 rows"), "{count}");

    let screen = scanned.screen.clone();
    screen.update(&mut scanned.vcx, |screen, cx| {
        screen.sort_table(TableColumn::Name, cx);
    });
    let first: String = label(&mut scanned, "folder-table-row-0").unwrap();
    assert!(first.starts_with(".Trash:"), "{first}");
    screen.update(&mut scanned.vcx, |screen, cx| {
        screen.sort_table(TableColumn::Name, cx);
    });
    let first: String = label(&mut scanned, "folder-table-row-0").unwrap();
    assert!(first.starts_with("Pictures:"), "{first}");

    let pictures: PathBuf = scanned.root.join("Pictures");
    screen.update(&mut scanned.vcx, |screen, cx| {
        screen.select_table_row(pictures.clone(), cx);
    });
    let detail: String = label(&mut scanned, "folder-table-detail").unwrap();
    assert_eq!(detail, "Details of Pictures");
    screen.update(&mut scanned.vcx, |screen, cx| {
        screen.open_folder(pictures.clone(), cx);
    });
    let folder: Arc<ScanSummary> = done(&scanned);
    assert_eq!(folder.root, scanned.root.join("Pictures"));
    assert!(folder.from_index());
}

#[gpui_kit::test]
fn a_nested_remeasurement_survives_navigation(cx: &mut TestAppContext) {
    let mut scanned = scanned(true, cx);
    let library = scanned.root.join("Library");
    let child = library.join("Containers");
    let screen = scanned.screen.clone();
    screen.update(&mut scanned.vcx, |screen, cx| {
        screen.push(library.clone(), cx);
    });
    scanned.model.update(&mut scanned.vcx, |model, cx| {
        model.mark_children_stale(&BTreeSet::from([child.clone()]), cx);
    });
    scanned.vcx.run_until_parked();
    let after = done(&scanned);
    assert!(after.remeasured.contains(&child));
    screen.update(&mut scanned.vcx, |screen, cx| screen.pop_to(0, cx));
    screen.update(&mut scanned.vcx, |screen, cx| screen.push(library, cx));
    assert!(Arc::ptr_eq(&after, &done(&scanned)));
}
