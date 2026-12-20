//! The folders of the Storage screen that need no new full scan: a folder
//! from the directory index of a scan (`SCAN-07`), and the stale marks and
//! the bounded new measurement after an operation settles (`STOR-14`).

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use gpui_kit::{AppContext as _, AsyncApp, Context};
use svalnir_agent::scan::CancellationToken;

use super::{AppModel, ScanGate, scan_allowed};
use crate::data::DataSource;
use crate::data::folder_index::IndexLookup;
use crate::data::model::{
    CategoryState, ChildSize, Loadable, OperationPhase, ScanState, ScanSummary,
};
use crate::data::records::{HistorySnapshot, OperationDetail};

/// The most children of one shown folder that one new measurement after an
/// operation measures (`STOR-14`). The other stale children keep the mark.
pub const REMEASURE_MAX_CHILDREN: usize = 16;

/// The direct child of `root` that contains `path`, or `None` when `path`
/// is not below `root`.
#[must_use]
pub fn child_containing(root: &Path, path: &Path) -> Option<PathBuf> {
    let relative: &Path = path.strip_prefix(root).ok()?;
    match relative.components().next()? {
        Component::Normal(name) => Some(root.join(name)),
        _ => None,
    }
}

/// The children of `summary` that contain a target of an operation of
/// `operations` that settled, whose effects can overlap or follow the scan, and
/// that is not in `handled`. Each such operation is added to `handled`.
pub fn stale_children<S: std::hash::BuildHasher>(
    summary: &ScanSummary,
    operations: &[OperationDetail],
    handled: &mut std::collections::HashSet<String, S>,
) -> BTreeSet<PathBuf> {
    let started = scan_start(summary);
    let mut stale: BTreeSet<PathBuf> = BTreeSet::new();
    let rows = std::cell::LazyCell::new(|| {
        summary
            .children
            .iter()
            .filter(|row| row.group.is_none())
            .map(|row| row.path.as_path())
            .collect::<std::collections::HashSet<_>>()
    });
    for operation in operations {
        let settled: bool = !matches!(
            operation.phase,
            OperationPhase::Pending | OperationPhase::Running
        );
        if !settled
            || operation.effects_through.is_some_and(|end| end < started)
            || handled.contains(&operation.operation_id)
            || !operation.targets.iter().any(|target| target.path.is_some())
        {
            continue;
        }
        handled.insert(operation.operation_id.clone());
        for (path, destination) in operation.targets.iter().flat_map(|target| {
            target
                .path
                .iter()
                .map(|path| (path, false))
                .chain(target.restore_destination.iter().map(|path| (path, true)))
        }) {
            if summary.root.starts_with(path) {
                stale.insert(summary.root.clone());
            } else if let Some(child) = child_containing(&summary.root, path) {
                if rows.contains(child.as_path()) {
                    stale.insert(child);
                } else if destination
                    || summary.saved
                    || summary.from_index()
                    || rows.len() < summary.children.len()
                {
                    stale.insert(summary.root.clone());
                }
            }
        }
    }
    stale
}

fn scan_start(summary: &ScanSummary) -> SystemTime {
    summary
        .elapsed
        .and_then(|elapsed| summary.finished_at.checked_sub(elapsed))
        .unwrap_or(SystemTime::UNIX_EPOCH)
}

fn changes_since_scan(
    summary: &ScanSummary,
    history: &HistorySnapshot,
    handled: &mut std::collections::HashSet<String>,
) -> BTreeSet<PathBuf> {
    let mut stale = stale_children(summary, &history.operations, handled);
    if history
        .omitted_at
        .is_some_and(|time| time >= scan_start(summary))
        && !summary.stale.contains(&summary.root)
    {
        stale.insert(summary.root.clone());
    }
    stale
}

fn inspection_changed(captured_at: SystemTime, history: &HistorySnapshot) -> bool {
    history.omitted_at.is_some_and(|time| time >= captured_at)
        || history.operations.iter().any(|operation| {
            operation
                .effects_through
                .is_none_or(|end| end >= captured_at)
                && !matches!(
                    operation.phase,
                    OperationPhase::Pending | OperationPhase::Running
                )
                && operation.targets.iter().any(|target| target.path.is_some())
        })
}

/// `summary` with the children of `stale` marked stale.
fn with_stale(summary: &ScanSummary, stale: &BTreeSet<PathBuf>) -> ScanSummary {
    let mut next: ScanSummary = summary.clone();
    next.categories =
        CategoryState::Unavailable("Rescan to update categories after cleanup".to_owned());
    next.kinds = None;
    next.largest_files.clear();
    next.largest_directories.clear();
    next.complete = false;
    if stale.contains(&summary.root) {
        next.children.retain(|row| row.group.is_none());
    }
    for path in stale {
        next.remeasured.remove(path);
        next.stale.insert(path.clone());
    }
    next
}

/// `summary` with the new measurements of `results`. A measured child
/// replaces the old one, and the totals change by the difference; a child
/// that is gone leaves the list. A failed measurement keeps the stale mark.
#[must_use]
pub fn with_measurements(
    summary: &ScanSummary,
    results: Vec<(PathBuf, Result<Option<ChildSize>, String>)>,
) -> ScanSummary {
    let mut next: ScanSummary = summary.clone();
    for (path, result) in results {
        let Ok(measured) = result else {
            continue;
        };
        // A child with no row of its own has no figures to replace.
        let Some(position) = next
            .children
            .iter()
            .position(|child| child.group.is_none() && child.path == path)
        else {
            continue;
        };
        let (old_logical, old_allocated): (u64, u64) = next
            .children
            .get(position)
            .map_or((0, 0), |child| (child.logical, child.allocated));
        let (new_logical, new_allocated): (u64, u64) = measured
            .as_ref()
            .map_or((0, 0), |child| (child.logical, child.allocated));
        next.total_logical = next
            .total_logical
            .saturating_sub(old_logical)
            .saturating_add(new_logical);
        next.total_allocated = next
            .total_allocated
            .saturating_sub(old_allocated)
            .saturating_add(new_allocated);
        match measured {
            Some(mut child) => {
                if let Some(previous) = next.children.get(position) {
                    child.category = child.category.or(previous.category);
                    child.name.clone_from(&previous.name);
                }
                if let Some(slot) = next.children.get_mut(position) {
                    *slot = child;
                }
            }
            None => {
                next.children.remove(position);
            }
        }
        next.stale.remove(&path);
        next.remeasured.insert(path);
    }
    next
}

impl AppModel {
    /// Keeps the index of `summary` when it is the result of a scan root
    /// with an index.
    pub(super) fn keep_index(&mut self, summary: &Arc<ScanSummary>) {
        if summary.index.is_some() && summary.index_position == Some(0) {
            self.index_base = Some(Arc::clone(summary));
            self.folder_views.clear();
        }
        // The new scan has the effect of each earlier operation below it.
        self.handled_operations
            .retain(|root, _| !root.starts_with(&summary.root));
        self.index_notice = None;
        self.checked_history = None;
    }

    /// Shows `next` and keeps it as the view of its folder, so that its
    /// marks and new measurements stay when the user comes back to it.
    fn replace_shown(&mut self, next: Arc<ScanSummary>) {
        if let Some(base) = &self.index_base
            && base.root == next.root
        {
            self.index_base = Some(Arc::clone(&next));
        }
        if let Some(view) = self.folder_views.get_mut(&next.root) {
            *view = Arc::clone(&next);
        }
        if let Some(record) = self.scan_records.iter_mut().find(|record| {
            record.latest.root == next.root && record.latest.finished_at == next.finished_at
        }) {
            record.latest = Arc::clone(&next);
        }
        self.scan = ScanState::Done(next);
    }

    /// Shows the folder `root` from the directory index of the last scan,
    /// with no new scan (`SCAN-07`). Returns `false` when the index has no
    /// record of the folder; the model then says why in `index_notice` when
    /// the folder is below the root of the index.
    pub fn open_from_index(&mut self, root: &Path, cx: &mut Context<Self>) -> bool {
        self.index_notice = None;
        if matches!(self.scan, ScanState::Running { .. }) {
            return false;
        }
        let Some(base) = self.index_base.clone() else {
            return false;
        };
        if root != base.root
            && base
                .stale
                .iter()
                .chain(&base.remeasured)
                .any(|changed| root.starts_with(changed))
        {
            self.index_notice =
                Some("The folder changed after the scan. A new scan measures it.".to_owned());
            return false;
        }
        let Some(index) = base.index.clone() else {
            return false;
        };
        let shown: Option<Arc<ScanSummary>> = match index.lookup(root) {
            IndexLookup::Found(0) => Some(Arc::clone(&base)),
            IndexLookup::Found(position) => match self.folder_views.get(root) {
                Some(view) => Some(Arc::clone(view)),
                None => index.summary_of(position, &base).map(|view| {
                    let view: Arc<ScanSummary> = Arc::new(view);
                    self.folder_views
                        .insert(root.to_path_buf(), Arc::clone(&view));
                    view
                }),
            },
            IndexLookup::NotIndexed => {
                self.index_notice = Some(format!(
                    "The index of the scan of {} has no record of this folder: it is outside \
                     the bound of {} folders, or the scan did not open it. A new scan measures it.",
                    base.root.display(),
                    index.limit
                ));
                None
            }
            IndexLookup::Outside => None,
        };
        let Some(shown) = shown else {
            cx.notify();
            return false;
        };
        self.stop_remeasure();
        self.queue_stale(&shown);
        self.scan = ScanState::Done(shown);
        // The history is checked again for this folder; an operation that
        // it already counted does not count again.
        self.checked_history = None;
        self.check_operations(cx);
        self.start_remeasure(cx);
        cx.notify();
        true
    }

    /// Marks the children of the shown scan that contain a target of an
    /// operation that settled after the scan, and measures them again
    /// (`STOR-14`). The model calls it after each read.
    pub(super) fn check_operations(&mut self, cx: &mut Context<Self>) {
        let history: Arc<HistorySnapshot> = match &self.history_records {
            Loadable::Ready(history) | Loadable::Stale(history) => Arc::clone(history),
            Loadable::Loading | Loadable::Unavailable(_) => return,
        };
        if self
            .checked_history
            .as_ref()
            .is_some_and(|checked| Arc::ptr_eq(checked, &history))
        {
            return;
        }
        if let Loadable::Ready(snapshot) = &self.cleanup
            && inspection_changed(snapshot.captured_at, &history)
        {
            self.cleanup = Loadable::Stale(Arc::clone(snapshot));
        }
        self.checked_history = Some(Arc::clone(&history));
        let ScanState::Done(summary) = &self.scan else {
            return;
        };
        for record in &mut self.scan_records {
            if !self.archive.historical && record.latest.root == summary.root {
                continue;
            }
            let handled = self
                .handled_operations
                .entry(record.latest.root.clone())
                .or_default();
            let stale = changes_since_scan(&record.latest, &history, handled);
            if !stale.is_empty() {
                record.latest = Arc::new(with_stale(&record.latest, &stale));
                if !self.archive.historical
                    && self
                        .index_base
                        .as_ref()
                        .is_some_and(|base| base.root == record.latest.root)
                {
                    self.index_base = Some(Arc::clone(&record.latest));
                }
            }
        }
        if self.archive.historical {
            return;
        }
        let handled = self
            .handled_operations
            .entry(summary.root.clone())
            .or_default();
        let stale = changes_since_scan(summary, &history, handled);
        if stale.is_empty() {
            return;
        }
        self.mark_children_stale(&stale, cx);
    }

    /// Marks the children `stale` of the shown scan and starts their new
    /// measurement.
    pub fn mark_children_stale(&mut self, stale: &BTreeSet<PathBuf>, cx: &mut Context<Self>) {
        let ScanState::Done(summary) = &self.scan else {
            return;
        };
        let next: Arc<ScanSummary> = Arc::new(with_stale(summary, stale));
        self.stop_remeasure();
        self.queue_stale(&next);
        self.replace_shown(next);
        self.trash_selection = None;
        if let Loadable::Ready(snapshot) = &self.cleanup {
            self.cleanup = Loadable::Stale(Arc::clone(snapshot));
        }
        self.start_remeasure(cx);
        cx.notify();
    }

    fn queue_stale(&mut self, summary: &ScanSummary) {
        self.remeasure_pending = summary
            .stale
            .iter()
            .filter(|path| **path != summary.root)
            .cloned()
            .collect();
    }

    /// Stops a new measurement that runs.
    pub(super) fn stop_remeasure(&mut self) {
        if let Some(cancel) = self.remeasure_cancel.take() {
            cancel.cancel();
        }
        self.remeasure_task = None;
        self.remeasure_pending.clear();
    }

    /// Measures the stale children of the shown scan again on a background
    /// thread, at most [`REMEASURE_MAX_CHILDREN`], each with the bound of
    /// [`DataSource::measure_child`]. Under memory pressure nothing runs, and
    /// the marks stay.
    pub(super) fn start_remeasure(&mut self, cx: &mut Context<Self>) {
        if self.remeasure_task.is_some() || scan_allowed(&self.host) != ScanGate::Start {
            return;
        }
        let ScanState::Done(summary) = &self.scan else {
            return;
        };
        let end = self.remeasure_pending.len().min(REMEASURE_MAX_CHILDREN);
        let targets: Vec<PathBuf> = self.remeasure_pending.drain(..end).collect();
        if targets.is_empty() {
            return;
        }
        let root: PathBuf = summary.root.clone();
        let cancel: CancellationToken = CancellationToken::new();
        self.remeasure_cancel = Some(cancel.clone());
        let source: Arc<dyn DataSource> = Arc::clone(&self.source);
        let job = cx.background_spawn(async move {
            targets
                .into_iter()
                .take_while(|_| !cancel.is_cancelled())
                .map(|path| {
                    let result = source.measure_child(&path, &cancel);
                    (path, result)
                })
                .collect::<Vec<(PathBuf, Result<Option<ChildSize>, String>)>>()
        });
        self.remeasure_task = Some(cx.spawn(async move |this, cx: &mut AsyncApp| {
            let results = job.await;
            let _alive: bool = this
                .update(cx, |model, cx| {
                    model.remeasure_task = None;
                    model.remeasure_cancel = None;
                    if let ScanState::Done(summary) = &model.scan
                        && summary.root == root
                    {
                        let next: Arc<ScanSummary> = Arc::new(with_measurements(summary, results));
                        model.replace_shown(next);
                        model.start_remeasure(cx);
                    }
                    cx.notify();
                })
                .is_ok();
        }));
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashSet};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, SystemTime};

    use super::{child_containing, stale_children, with_measurements};
    use crate::data::model::{CategoryState, ChildSize, OperationPhase, ScanEnd, ScanSummary};
    use crate::data::records::{OperationDetail, TargetDetail};

    fn child(name: &str, allocated: u64) -> ChildSize {
        ChildSize {
            name: name.to_owned(),
            path: PathBuf::from("/r").join(name),
            is_directory: true,
            logical: allocated,
            allocated,
            entries: None,
            modified: None,
            category: None,
            group: None,
        }
    }

    fn summary() -> ScanSummary {
        ScanSummary {
            root_identity: None,
            root: PathBuf::from("/r"),
            children: vec![child("a", 100), child("b", 50), child("c", 20)],
            total_logical: 170,
            total_allocated: 170,
            entries_examined: 3,
            complete: true,
            ended: ScanEnd::Finished,
            gaps: Vec::new(),
            elapsed: Some(Duration::from_secs(10)),
            finished_at: SystemTime::UNIX_EPOCH + Duration::from_secs(1_000),
            categories: CategoryState::Unavailable(String::new()),
            largest_files: Vec::new(),
            kinds: None,
            largest_directories: Vec::new(),
            scan_id: None,
            save_problem: None,
            saved: false,
            index: None,
            index_position: None,
            stale: BTreeSet::new(),
            remeasured: BTreeSet::new(),
        }
    }

    fn operation(
        id: &str,
        phase: OperationPhase,
        admitted: u64,
        paths: &[&str],
    ) -> OperationDetail {
        OperationDetail {
            operation_id: id.to_owned(),
            phase,
            state_text: String::new(),
            admitted_at: SystemTime::UNIX_EPOCH + Duration::from_secs(admitted),
            effects_through: Some(SystemTime::UNIX_EPOCH + Duration::from_secs(admitted)),
            trigger: "manual".to_owned(),
            automatic: false,
            origin: "gui".to_owned(),
            client_name: None,
            action_classes: Vec::new(),
            steps: Vec::new(),
            effects: Vec::new(),
            resources: Vec::new(),
            plan_id: "plan".to_owned(),
            step_details: Vec::new(),
            targets: paths
                .iter()
                .map(|path| TargetDetail {
                    target_id: (*path).to_owned(),
                    member: None,
                    effect: "removed".to_owned(),
                    dispatch: "submitted".to_owned(),
                    stop_reason: "none".to_owned(),
                    attribution: "caused".to_owned(),
                    error: None,
                    path: Some(PathBuf::from(path)),
                    restore_destination: None,
                })
                .collect(),
        }
    }

    #[test]
    fn a_restore_updates_both_locations_and_reveals_only_the_verified_destination() {
        let mut restored = operation("restored", OperationPhase::Completed, 2000, &["/r/a/item"]);
        let target = &mut restored.targets[0];
        target.restore_destination = Some(PathBuf::from("/r/b/item"));
        target.effect = "Refused".into();
        assert_eq!(target.reveal_path(), target.path.as_ref());
        target.effect = "Restored".into();
        assert_eq!(target.reveal_path(), target.restore_destination.as_ref());
        let stale = stale_children(
            &summary(),
            std::slice::from_ref(&restored),
            &mut HashSet::new(),
        );
        assert_eq!(
            stale,
            BTreeSet::from([PathBuf::from("/r/a"), PathBuf::from("/r/b")])
        );
        restored.targets[0].path = Some(PathBuf::from("/trash/file"));
        restored.targets[0].restore_destination = Some(PathBuf::from("/r/restored-file"));
        assert_eq!(
            stale_children(&summary(), &[restored], &mut HashSet::new()),
            BTreeSet::from([PathBuf::from("/r")])
        );
    }

    #[test]
    fn a_settled_operation_marks_the_children_that_contain_its_targets() {
        let mut handled: HashSet<String> = HashSet::new();
        let operations = vec![
            operation(
                "op-1",
                OperationPhase::Completed,
                2_000,
                &["/r/a/x/y", "/r/c", "/elsewhere/z"],
            ),
            // Before the scan started: its effect is in the scan.
            operation("op-2", OperationPhase::Completed, 500, &["/r/b/old"]),
            // Not settled yet.
            operation("op-3", OperationPhase::Running, 2_000, &["/r/b/new"]),
            // Below no child with a row of its own.
            operation("op-4", OperationPhase::Completed, 2_000, &["/r/zzz/file"]),
        ];
        let stale = stale_children(&summary(), &operations, &mut handled);
        assert_eq!(
            stale,
            BTreeSet::from([PathBuf::from("/r/a"), PathBuf::from("/r/c")])
        );
        assert!(handled.contains("op-1"));
        assert!(!handled.contains("op-3"));
        // An operation counts one time.
        assert!(stale_children(&summary(), &operations, &mut handled).is_empty());
    }

    #[test]
    fn a_missing_plan_is_retried_and_a_gap_invalidates_the_root_once() {
        let mut handled = HashSet::new();
        let mut history = crate::data::records::HistorySnapshot {
            captured_at: SystemTime::UNIX_EPOCH + Duration::from_secs(1050),
            journal_present: true,
            omitted_at: None,
            problems: vec![],
            totals: vec![],
            operations: vec![operation(
                "pending-path",
                OperationPhase::Completed,
                1001,
                &["/r/a/item"],
            )],
        };
        let mut current = summary();
        let path = history.operations[0].targets[0].path.take();
        assert_eq!(
            super::changes_since_scan(&current, &history, &mut handled),
            BTreeSet::new()
        );
        history.operations[0].targets[0].path = path;
        assert_eq!(
            super::changes_since_scan(&current, &history, &mut handled),
            BTreeSet::from([PathBuf::from("/r/a")])
        );
        assert!(super::inspection_changed(current.finished_at, &history));
        assert!(!super::inspection_changed(history.captured_at, &history));
        history.operations.clear();
        history.omitted_at = Some(SystemTime::UNIX_EPOCH + Duration::from_secs(989));
        assert_eq!(
            super::changes_since_scan(&current, &history, &mut handled),
            BTreeSet::new()
        );
        history.omitted_at = Some(current.finished_at);
        let stale = super::changes_since_scan(&current, &history, &mut handled);
        assert_eq!(stale, BTreeSet::from([current.root.clone()]));
        current = super::with_stale(&current, &stale);
        assert_eq!(
            super::changes_since_scan(&current, &history, &mut handled),
            BTreeSet::new()
        );
    }

    #[test]
    fn a_cleanup_that_spans_the_scan_invalidates_its_child() {
        let mut op = operation("overlap", OperationPhase::Completed, 900, &["/r/a/removed"]);
        op.effects_through = Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1_010));
        let dirty = stale_children(&summary(), &[op], &mut HashSet::new());
        assert_eq!(dirty, BTreeSet::from([PathBuf::from("/r/a")]));
    }

    #[test]
    fn unknown_completion_and_the_start_boundary_are_conservative() {
        for end in [
            None,
            Some(SystemTime::UNIX_EPOCH + Duration::from_secs(990)),
        ] {
            let mut op = operation("edge", OperationPhase::Completed, 900, &["/r/b/item"]);
            op.effects_through = end;
            assert_eq!(
                stale_children(&summary(), &[op], &mut HashSet::new()),
                BTreeSet::from([PathBuf::from("/r/b")])
            );
        }
    }

    #[test]
    fn a_grouped_target_invalidates_the_root_without_an_unbounded_measurement() {
        let mut saved = summary();
        saved.saved = true;
        let changes = [operation(
            "op-1",
            OperationPhase::Completed,
            2_000,
            &["/r/direct.log"],
        )];
        let stale = stale_children(&saved, &changes, &mut HashSet::new());
        assert_eq!(stale, BTreeSet::from([saved.root.clone()]));
        let next = super::with_stale(&saved, &stale);
        assert!(!next.complete);
        assert!(matches!(next.categories, CategoryState::Unavailable(_)));
    }

    #[test]
    fn a_new_measurement_changes_only_its_child_and_the_totals() {
        let mut shown: ScanSummary = summary();
        shown.stale = BTreeSet::from([
            PathBuf::from("/r/a"),
            PathBuf::from("/r/c"),
            PathBuf::from("/r/b"),
        ]);
        let next = with_measurements(
            &shown,
            vec![
                (PathBuf::from("/r/a"), Ok(Some(child("a", 40)))),
                (PathBuf::from("/r/c"), Ok(None)),
                (PathBuf::from("/r/b"), Err("failed".to_owned())),
                // No row: no change of the totals.
                (PathBuf::from("/r/new"), Ok(Some(child("new", 5)))),
            ],
        );
        assert_eq!(next.total_allocated, 90);
        assert_eq!(next.children.len(), 2);
        assert_eq!(next.children[0].allocated, 40);
        assert_eq!(next.stale, BTreeSet::from([PathBuf::from("/r/b")]));
        assert_eq!(
            next.remeasured,
            BTreeSet::from([PathBuf::from("/r/a"), PathBuf::from("/r/c")])
        );
    }

    #[test]
    fn only_a_path_below_the_root_has_a_child() {
        let root = Path::new("/r");
        assert_eq!(
            child_containing(root, Path::new("/r/a/b")),
            Some(PathBuf::from("/r/a"))
        );
        assert_eq!(child_containing(root, Path::new("/r")), None);
        assert_eq!(child_containing(root, Path::new("/s/a")), None);
    }

    #[test]
    fn the_storage_screen_reads_the_history() {
        // The stale marks need the operations while Storage shows.
        assert!(
            crate::shell::window::topics_of(crate::shell::nav::Screen::Storage)
                .contains(&crate::data::store::Topic::History)
        );
    }
}
