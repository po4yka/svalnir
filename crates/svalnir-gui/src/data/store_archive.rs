use super::{AppModel, ScanState, ScanSummary, monitoring_due};
use crate::data::live::{CATALOG_FILE, indexed_summary};
use gpui_kit::{AppContext as _, AsyncApp, Context};
use std::{path::Path, sync::Arc, time::SystemTime};
use svalnir_agent::{
    client::{
        scan_compare::{SavedScanEntry, ScanComparison, compare_saved_scans, saved_scan_page},
        storage::{SavedScanError, saved_scan},
    },
    runtime::storage_schedule::{self, ScheduleStatus},
    store::{QueryLimit, Store},
};
use svalnir_core::{file::LosslessPath, id::ScanId};

pub(crate) const PAGE: u32 = 5;

#[derive(Debug, Default)]
pub(crate) struct Pending {
    pub reading: bool,
    pub comparing: bool,
    pub opening: bool,
}

#[derive(Debug, Default)]
pub(crate) struct Archive {
    pub pending: Pending,
    pub expanded: bool,
    pub root: Option<LosslessPath>,
    pub offset: u32,
    pub entries: Vec<SavedScanEntry>,
    pub older: bool,
    pub error: Option<String>,
    pub anchor: Option<SavedScanEntry>,
    pub comparison: Option<Result<ScanComparison, String>>,
    pub historical: bool,
    pub schedule: Option<Result<Option<ScheduleStatus>, String>>,
    pub(super) open_request: u64,
    request: u64,
    compare_request: u64,
    checked: Option<SystemTime>,
}

fn catalog(directory: &Path) -> Result<Store, String> {
    Store::open_read_only(&directory.join(CATALOG_FILE)).map_err(|err| err.to_string())
}

pub(crate) fn page(
    directory: &Path,
    root: Option<&LosslessPath>,
    offset: u32,
) -> Result<Vec<SavedScanEntry>, String> {
    if !directory
        .join(CATALOG_FILE)
        .try_exists()
        .map_err(|err| err.to_string())?
    {
        return Ok(Vec::new());
    }
    let limit = QueryLimit::new(PAGE + 1).map_err(|err| err.to_string())?;
    saved_scan_page(&catalog(directory)?, limit, root, offset).map_err(|err| err.to_string())
}

pub(crate) fn open(directory: &Path, id: &ScanId) -> Result<ScanSummary, String> {
    let store = catalog(directory)?;
    let saved = saved_scan(&store, id)
        .map_err(|err| match err {
            SavedScanError::Store(error) => error.to_string(),
            SavedScanError::Unreadable => "This version cannot read the saved scan.".into(),
        })?
        .ok_or("The scan is no longer in history.")?;
    let rows = store.scan_directories(id).map_err(|err| err.to_string())?;
    Ok(indexed_summary(&saved, rows))
}

pub(crate) fn compare(
    directory: &Path,
    a: &SavedScanEntry,
    b: &SavedScanEntry,
) -> Result<ScanComparison, String> {
    let (before, after) =
        if (a.started_at, a.scan_id.as_str()) <= (b.started_at, b.scan_id.as_str()) {
            (a, b)
        } else {
            (b, a)
        };
    compare_saved_scans(&catalog(directory)?, &before.scan_id, &after.scan_id)
        .map_err(|err| err.to_string())
}

impl AppModel {
    pub(crate) fn refresh_archive(&mut self, force: bool, cx: &mut Context<Self>) {
        let Some(directory) = self.source.monitoring_directory().map(Path::to_owned) else {
            return;
        };
        let archive = &mut self.archive;
        if !force
            && (archive.pending.reading || !monitoring_due(archive.checked, SystemTime::now()))
        {
            return;
        }
        archive.pending.reading = true;
        archive.request = archive.request.wrapping_add(1);
        let request = archive.request;
        let (expanded, root, offset) = (archive.expanded, archive.root.clone(), archive.offset);
        cx.spawn(async move |this, cx: &mut AsyncApp| {
            let (schedule, entries) = cx
                .background_spawn(async move {
                    let schedule =
                        storage_schedule::read(&directory).map_err(|err| err.to_string());
                    (
                        schedule,
                        expanded.then(|| page(&directory, root.as_ref(), offset)),
                    )
                })
                .await;
            let _alive = this
                .update(cx, |model, cx| {
                    let archive = &mut model.archive;
                    if archive.request != request {
                        return;
                    }
                    archive.checked = Some(SystemTime::now());
                    archive.pending.reading = false;
                    archive.schedule = Some(schedule);
                    match entries {
                        Some(Ok(mut rows)) => {
                            archive.error = None;
                            archive.older = rows.len() > PAGE as usize;
                            rows.truncate(PAGE as usize);
                            archive.entries = rows;
                        }
                        Some(Err(error)) => {
                            archive.error = Some(error);
                            archive.entries.clear();
                            archive.older = false;
                        }
                        None => {}
                    }
                    cx.notify();
                })
                .is_ok();
        })
        .detach();
        cx.notify();
    }

    pub(crate) fn set_page(
        &mut self,
        root: Option<LosslessPath>,
        offset: u32,
        cx: &mut Context<Self>,
    ) {
        let archive = &mut self.archive;
        archive.offset = offset;
        archive.root = root;
        archive.entries.clear();
        archive.older = false;
        archive.error = None;
        self.refresh_archive(true, cx);
    }

    pub(crate) fn select_snapshot(
        &mut self,
        entry: Option<SavedScanEntry>,
        cx: &mut Context<Self>,
    ) {
        let archive = &mut self.archive;
        archive.compare_request = archive.compare_request.wrapping_add(1);
        let request = archive.compare_request;
        archive.comparison = None;
        archive.pending.comparing = false;
        cx.notify();
        let Some(entry) = entry else {
            archive.anchor = None;
            return;
        };
        let Some(first) = archive.anchor.clone() else {
            let root = entry.root.clone();
            archive.anchor = Some(entry);
            if archive.root.as_ref() != Some(&root) {
                self.set_page(Some(root), 0, cx);
            }
            return;
        };
        let Some(directory) = self.source.monitoring_directory().map(Path::to_owned) else {
            return;
        };
        archive.pending.comparing = true;
        cx.spawn(async move |this, cx: &mut AsyncApp| {
            let result = cx
                .background_spawn(async move { compare(&directory, &first, &entry) })
                .await;
            let _alive = this
                .update(cx, |model, cx| {
                    if model.archive.compare_request == request {
                        model.archive.pending.comparing = false;
                        model.archive.comparison = Some(result);
                        cx.notify();
                    }
                })
                .is_ok();
        })
        .detach();
    }

    pub(crate) fn begin_open(&mut self, cx: &mut Context<Self>) -> Option<u64> {
        if matches!(self.scan, ScanState::Running { .. }) || self.archive.pending.opening {
            return None;
        }
        self.archive.pending.opening = true;
        self.archive.open_request = self.archive.open_request.wrapping_add(1);
        cx.notify();
        Some(self.archive.open_request)
    }

    pub(crate) fn finish_open(
        &mut self,
        request: u64,
        result: Result<ScanSummary, String>,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.archive.open_request != request {
            return false;
        }
        self.archive.pending.opening = false;
        cx.notify();
        let summary = match result {
            Ok(summary) => Arc::new(summary),
            Err(reason) => {
                self.scan_notice = Some(reason);
                return false;
            }
        };
        self.stop_remeasure();
        self.pending_scan = None;
        self.index_base = None;
        self.folder_views.clear();
        self.keep_index(&summary);
        self.scan = ScanState::Done(summary);
        self.scan_notice = Some(
            "Historical snapshot. Rescan to measure current files or prepare a Trash plan.".into(),
        );
        self.archive.historical = true;
        self.archive.expanded = false;
        true
    }
}
