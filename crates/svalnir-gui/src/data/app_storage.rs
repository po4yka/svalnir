use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use gpui_kit::{Image, ImageFormat};

use svalnir_agent::apps::orphans::{
    DEFAULT_ORPHAN_QUIET, HostLaunchServices, LaunchServicesState, LocationOutcome, OrphanReport,
    OrphanRequest, orphan_report,
};
use svalnir_agent::apps::storage::{ApplicationStorage, SizeView, storage_rows};
use svalnir_agent::apps::{HostSignatures, Inventory, InventoryRequest, read_inventory};
use svalnir_agent::scan::{CancellationToken, FullDiskAccess, WallScanClock};
use svalnir_core::app::AppFolder;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrphanRow {
    pub path: PathBuf,
    pub location: &'static str,
    pub modified_unix_s: Option<i64>,
    pub size: Option<SizeView>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppStorageSnapshot {
    pub captured_at: SystemTime,
    pub source: &'static str,
    pub applications: Vec<ApplicationStorage>,
    pub truncated: bool,
    pub full_disk_access: bool,
    pub orphans: Vec<OrphanRow>,
    pub locations_not_read: Vec<String>,
    pub recent_left_out: u64,
    pub launch_services_claimed: u64,
    pub launch_services_read: bool,
    pub icons: Vec<Option<Arc<Image>>>,
}

pub const MAX_ICONS: usize = 64;

const ICON_PIXELS: usize = 64;

#[cfg(target_os = "macos")]
fn finder_icon(path: &Path) -> Option<Arc<Image>> {
    use objc2_app_kit::{NSBitmapImageRep, NSWorkspace};
    use objc2_foundation::NSString;

    let image = NSWorkspace::sharedWorkspace().iconForFile(&NSString::from_str(path.to_str()?));
    let tiff = image.TIFFRepresentation()?;
    let representations = NSBitmapImageRep::imageRepsWithData(&tiff);
    let chosen = representations
        .iter()
        .filter_map(|representation| representation.downcast::<NSBitmapImageRep>().ok())
        .min_by_key(|representation| {
            let wide: usize = usize::try_from(representation.pixelsWide()).unwrap_or(0);
            (wide < ICON_PIXELS, wide.abs_diff(ICON_PIXELS))
        })?;
    let bytes: Vec<u8> = chosen.TIFFRepresentation()?.to_vec();
    Some(Arc::new(Image::from_bytes(ImageFormat::Tiff, bytes)))
}

#[cfg(not(target_os = "macos"))]
fn finder_icon(_path: &Path) -> Option<Arc<Image>> {
    None
}

fn read_icons(applications: &[ApplicationStorage]) -> Vec<Option<Arc<Image>>> {
    applications
        .iter()
        .take(MAX_ICONS)
        .map(|application| finder_icon(&application.path))
        .collect()
}

fn orphan_rows(report: &OrphanReport) -> Vec<OrphanRow> {
    report
        .entries
        .iter()
        .map(|entry| OrphanRow {
            path: entry.path.clone(),
            location: entry.location.directory(),
            modified_unix_s: entry.modified_unix_s,
            size: entry.size.allocated().map(|(bytes, complete)| SizeView {
                bytes: bytes.get(),
                complete,
            }),
        })
        .collect()
}

fn not_read(report: &OrphanReport) -> Vec<String> {
    report
        .locations
        .iter()
        .filter_map(|reading| {
            let cause: &str = match reading.outcome {
                LocationOutcome::Examined | LocationOutcome::Absent => return None,
                LocationOutcome::ConsentRequired => "Full Disk Access is needed",
                LocationOutcome::NotReadable => "not readable",
            };
            Some(format!("{} ({cause})", reading.location.directory()))
        })
        .collect()
}

#[must_use]
pub fn read_host(home: &Path, access: FullDiskAccess) -> AppStorageSnapshot {
    let request: InventoryRequest = InventoryRequest::of_host(Some(home.to_path_buf()), access);
    let cancel: CancellationToken = CancellationToken::new();
    let inventory: Inventory = read_inventory(&request, &HostSignatures, &cancel, &WallScanClock);
    let report: OrphanReport = orphan_report(
        &OrphanRequest {
            home,
            inventory: &inventory,
            full_disk_access: access,
            now: SystemTime::now(),
            quiet: DEFAULT_ORPHAN_QUIET,
            measure: true,
            limits: request.limits,
            launch_services: &HostLaunchServices,
        },
        &cancel,
        &WallScanClock,
    );
    let applications: Vec<ApplicationStorage> = storage_rows(&inventory);
    AppStorageSnapshot {
        captured_at: SystemTime::now(),
        source: "Live",
        icons: read_icons(&applications),
        applications,
        truncated: inventory.truncated,
        full_disk_access: access.opens_gated_areas(),
        orphans: orphan_rows(&report),
        locations_not_read: not_read(&report),
        recent_left_out: report.recent_left_out,
        launch_services_claimed: report.launch_services_claimed,
        launch_services_read: report.launch_services == LaunchServicesState::Read,
    }
}

const GB: u64 = 1_000_000_000;
const MB: u64 = 1_000_000;

fn application(
    name: &str,
    identifier: &str,
    bundle: u64,
    data: Option<u64>,
    entries: usize,
) -> ApplicationStorage {
    ApplicationStorage {
        name: name.to_owned(),
        identifier: Some(identifier.to_owned()),
        path: PathBuf::from(format!("/Applications/{name}.app")),
        folder: AppFolder::Local,
        apple: false,
        bundle_size: Some(SizeView {
            bytes: bundle,
            complete: true,
        }),
        data_size: data.map(|bytes| SizeView {
            bytes,
            complete: true,
        }),
        data_entries: entries,
        last_used: None,
    }
}

#[must_use]
pub fn fixture(captured_at: SystemTime) -> AppStorageSnapshot {
    let orphan = |name: &str, location: &'static str, bytes: u64, modified: i64| OrphanRow {
        path: PathBuf::from(format!("/Users/fixture/{location}/{name}")),
        location,
        modified_unix_s: Some(modified),
        size: Some(SizeView {
            bytes,
            complete: true,
        }),
    };
    AppStorageSnapshot {
        captured_at,
        source: "Fixture",
        applications: vec![
            application("Xcode", "com.apple.dt.Xcode", 12 * GB, Some(31 * GB), 4),
            application("Docker", "com.docker.docker", 2 * GB, Some(18 * GB), 3),
            application(
                "Slack",
                "com.tinyspeck.slackmacgap",
                520 * MB,
                Some(1_400 * MB),
                5,
            ),
            application("Figma", "com.figma.Desktop", 410 * MB, Some(780 * MB), 2),
            application("Notes Pro", "com.example.notes", 96 * MB, None, 0),
        ],
        truncated: false,
        full_disk_access: false,
        orphans: vec![
            orphan(
                "com.example.OldEditor",
                "Library/Application Support",
                2_100 * MB,
                1_754_000_000,
            ),
            orphan(
                "com.example.TrialVPN",
                "Library/Caches",
                340 * MB,
                1_752_000_000,
            ),
            orphan(
                "com.example.Recorder.helper",
                "Library/Logs",
                12 * MB,
                1_749_000_000,
            ),
        ],
        locations_not_read: vec![
            "Library/Containers (Full Disk Access is needed)".to_owned(),
            "Library/Group Containers (Full Disk Access is needed)".to_owned(),
        ],
        recent_left_out: 4,
        launch_services_claimed: 2,
        launch_services_read: true,
        icons: Vec::new(),
    }
}
