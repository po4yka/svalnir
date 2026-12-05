use serde::Serialize;
use svalnir_agent::apps::orphans::{
    DEFAULT_ORPHAN_QUIET, HostLaunchServices, LaunchServicesState, LocationOutcome,
    ORPHAN_EVIDENCE, OrphanReport, OrphanRequest, orphan_report,
};
use svalnir_agent::apps::storage::{ApplicationStorage, STORAGE_NOTE, SizeView, storage_rows};
use svalnir_agent::apps::{
    FolderReading, HostSignatures, Inventory, InventoryRequest, read_inventory,
};
use svalnir_agent::scan::{CancellationToken, FullDiskAccess, WallScanClock};
use svalnir_core::app::AppFolder;

use super::{CommandFailure, Invocation};
use crate::output::{ErrorBody, ErrorFamily, ErrorStage, ExitStatus, Kind};
use crate::text::{human_bytes, put_line};

#[derive(Debug, Serialize)]
pub(crate) struct StorageView {
    pub(crate) applications: Vec<ApplicationStorage>,
    pub(crate) folders: Vec<FolderReading>,
    pub(crate) truncated: bool,
    pub(crate) full_disk_access: FullDiskAccess,
    pub(crate) note: &'static str,
}

pub(crate) fn storage_view(inventory: &Inventory) -> StorageView {
    StorageView {
        applications: storage_rows(inventory),
        folders: inventory.folders.clone(),
        truncated: inventory.truncated,
        full_disk_access: inventory.full_disk_access,
        note: STORAGE_NOTE,
    }
}

fn size_text(size: Option<SizeView>) -> String {
    size.map_or_else(
        || "unavailable".to_owned(),
        |size| {
            format!(
                "{}{}",
                human_bytes(size.bytes),
                if size.complete { "" } else { " or more" }
            )
        },
    )
}

impl StorageView {
    fn render(&self) -> String {
        let mut out: String = String::new();
        put_line!(out, "Applications: {}", self.applications.len());
        for application in &self.applications {
            let data: String = if application.data_entries == 0 {
                "no data entry".to_owned()
            } else {
                format!(
                    "data {} in {} entries",
                    size_text(application.data_size),
                    application.data_entries
                )
            };
            put_line!(
                out,
                "  {}   bundle {}   {data}   {}",
                application.name,
                size_text(application.bundle_size),
                application.path.display()
            );
        }
        if self.truncated {
            put_line!(
                out,
                "The bundle bound stopped the inventory; more applications exist."
            );
        }
        put_line!(out, "Note: {}", self.note);
        out
    }
}

pub(crate) fn storage(invocation: &mut Invocation<'_>) -> Result<ExitStatus, CommandFailure> {
    let environment = invocation.environment;
    let mut request: InventoryRequest = InventoryRequest::of_host(
        environment.home.clone(),
        environment.seams.full_disk_access(),
    );
    if cfg!(test) {
        request
            .folders
            .retain(|folder| folder.folder == AppFolder::User);
    }
    let cancel: CancellationToken = CancellationToken::new();
    let inventory: Inventory = read_inventory(&request, &HostSignatures, &cancel, &WallScanClock);
    let view: StorageView = storage_view(&inventory);
    invocation.emit(Kind::Report, &view, StorageView::render)?;
    Ok(ExitStatus::Success)
}

fn render_orphans(report: &OrphanReport) -> String {
    let mut out: String = String::new();
    put_line!(
        out,
        "Library entries that no installed application claims, unchanged for {} days: {}",
        report.quiet_period_s / 86_400,
        report.entries.len()
    );
    for entry in &report.entries {
        let size: String = entry.size.allocated().map_or_else(
            || "size unavailable".to_owned(),
            |(bytes, complete)| {
                format!(
                    "{}{}",
                    human_bytes(bytes.get()),
                    if complete { "" } else { " or more" }
                )
            },
        );
        put_line!(
            out,
            "  {}   {}   {size}",
            entry.path.display(),
            entry.location.as_str()
        );
    }
    for reading in &report.locations {
        if reading.outcome != LocationOutcome::Examined {
            put_line!(
                out,
                "  Not read: {} ({})",
                reading.path.display(),
                match reading.outcome {
                    LocationOutcome::Absent => "absent",
                    LocationOutcome::ConsentRequired => "consent_required",
                    _ => "not_readable",
                }
            );
        }
    }
    if report.recent_left_out > 0 {
        put_line!(
            out,
            "  Left out because they changed in the quiet period: {}",
            report.recent_left_out
        );
    }
    if report.launch_services_claimed > 0 {
        put_line!(
            out,
            "  Left out because Launch Services knows an application for the name: {}",
            report.launch_services_claimed
        );
    }
    if report.launch_services == LaunchServicesState::Unavailable {
        put_line!(
            out,
            "  Launch Services could not be read; only the inventory claims names."
        );
    }
    put_line!(out, "Evidence: {ORPHAN_EVIDENCE}");
    put_line!(out, "Note: {}", report.note);
    out
}

pub(crate) fn orphans(invocation: &mut Invocation<'_>) -> Result<ExitStatus, CommandFailure> {
    let environment = invocation.environment;
    let Some(home) = environment.home.clone() else {
        return Err(ErrorBody::new(
            "home_directory_unavailable",
            ErrorFamily::Native,
            ErrorStage::Dispatch,
            "the home directory of the user is not known, so no Library location can be read; the command made no change",
        )
        .into());
    };
    let access: FullDiskAccess = environment.seams.full_disk_access();
    let mut request: InventoryRequest = InventoryRequest::of_host(Some(home.clone()), access);
    request.measure = false;
    if cfg!(test) {
        request
            .folders
            .retain(|folder| folder.folder == AppFolder::User);
    }
    let cancel: CancellationToken = CancellationToken::new();
    let inventory: Inventory = read_inventory(&request, &HostSignatures, &cancel, &WallScanClock);
    let report: OrphanReport = orphan_report(
        &OrphanRequest {
            home: &home,
            inventory: &inventory,
            full_disk_access: access,
            now: std::time::SystemTime::now(),
            quiet: DEFAULT_ORPHAN_QUIET,
            measure: true,
            limits: request.limits,
            launch_services: &HostLaunchServices,
        },
        &cancel,
        &WallScanClock,
    );
    invocation.emit(Kind::Report, &report, render_orphans)?;
    Ok(ExitStatus::Success)
}
