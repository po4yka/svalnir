use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use svalnir_core::app::{DataLocation, is_apple_identifier};
use svalnir_core::file::LosslessPath;

use super::{Inventory, MeasureBudget, MeasureLimits, SizeReading, SizeUnavailable, measure};
use crate::rules::app_caches::has_identifier_form;
use crate::scan::{CancellationToken, ConsentGate, FullDiskAccess, ScanClock};

pub const ORPHAN_LOCATIONS: [DataLocation; 7] = [
    DataLocation::Container,
    DataLocation::GroupContainer,
    DataLocation::ApplicationSupport,
    DataLocation::Caches,
    DataLocation::Logs,
    DataLocation::HttpStorage,
    DataLocation::Webkit,
];

pub const DEFAULT_ORPHAN_QUIET: Duration = Duration::from_hours(720);
pub const MAX_ORPHAN_ENTRIES: usize = 1_024;
pub const MAX_LOCATION_CHILDREN: usize = 16_384;

pub const ORPHAN_EVIDENCE: &str = "No installed application and no application group of the inventory claims the name. This is weak evidence: an application on another volume, a command-line tool, or a later installation can own the data.";
pub const ORPHAN_NOTE: &str = "A read-only report with no removal mode: a person can put an entry in a manual Trash plan. Apple identifiers are left out.";

pub trait LaunchServices: std::fmt::Debug {
    fn registered(&self, identifier: &str) -> Option<bool>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct HostLaunchServices;

impl LaunchServices for HostLaunchServices {
    #[cfg(target_os = "macos")]
    fn registered(&self, identifier: &str) -> Option<bool> {
        let name = objc2_foundation::NSString::from_str(identifier);
        Some(
            objc2_app_kit::NSWorkspace::sharedWorkspace()
                .URLForApplicationWithBundleIdentifier(&name)
                .is_some(),
        )
    }

    #[cfg(not(target_os = "macos"))]
    fn registered(&self, _identifier: &str) -> Option<bool> {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchServicesState {
    Read,
    Unavailable,
}

#[derive(Debug, Clone)]
pub struct OrphanRequest<'a> {
    pub home: &'a Path,
    pub inventory: &'a Inventory,
    pub full_disk_access: FullDiskAccess,
    pub now: SystemTime,
    pub quiet: Duration,
    pub measure: bool,
    pub limits: MeasureLimits,
    pub launch_services: &'a dyn LaunchServices,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LocationOutcome {
    Examined,
    Absent,
    ConsentRequired,
    NotReadable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocationReading {
    pub location: DataLocation,
    pub path: PathBuf,
    pub outcome: LocationOutcome,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OrphanEntry {
    pub path: PathBuf,
    pub location: DataLocation,
    pub name: String,
    pub modified_unix_s: Option<i64>,
    pub size: SizeReading,
    pub evidence: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OrphanReport {
    pub locations: Vec<LocationReading>,
    pub entries: Vec<OrphanEntry>,
    pub recent_left_out: u64,
    pub truncated: bool,
    pub quiet_period_s: u64,
    pub launch_services: LaunchServicesState,
    pub launch_services_claimed: u64,
    pub note: &'static str,
}

struct Claims {
    identifiers: Vec<String>,
    groups: Vec<String>,
}

impl Claims {
    fn of(inventory: &Inventory) -> Self {
        let mut identifiers: Vec<String> = Vec::new();
        let mut groups: Vec<String> = Vec::new();
        for application in &inventory.applications {
            if let Some(identifier) = application.identifier() {
                identifiers.push(identifier.to_ascii_lowercase());
            }
            groups.extend(
                application
                    .signature
                    .app_groups()
                    .iter()
                    .map(|group| group.to_ascii_lowercase()),
            );
        }
        Self {
            identifiers,
            groups,
        }
    }

    fn claims(&self, name: &str) -> bool {
        let name: String = name.to_ascii_lowercase();
        self.groups.contains(&name)
            || self.identifiers.iter().any(|identifier| {
                name == *identifier
                    || name
                        .strip_prefix(identifier.as_str())
                        .is_some_and(|rest| rest.starts_with('.'))
            })
    }
}

fn launch_services_claims(
    services: &dyn LaunchServices,
    name: &str,
    state: &mut LaunchServicesState,
) -> bool {
    let parts: Vec<&str> = name.split('.').collect();
    (3..=parts.len()).rev().any(|count| {
        let registered: Option<bool> = services.registered(&parts[..count].join("."));
        if registered.is_none() {
            *state = LaunchServicesState::Unavailable;
        }
        registered.unwrap_or(false)
    })
}

fn child_names(path: &Path, reading: &mut LocationReading) -> Option<Vec<String>> {
    let children = match std::fs::read_dir(path) {
        Ok(children) => children,
        Err(error) => {
            reading.outcome = if error.kind() == std::io::ErrorKind::NotFound {
                LocationOutcome::Absent
            } else {
                LocationOutcome::NotReadable
            };
            return None;
        }
    };
    let mut names: Vec<String> = Vec::new();
    for child in children.flatten() {
        if names.len() >= MAX_LOCATION_CHILDREN {
            reading.truncated = true;
            break;
        }
        if let Ok(name) = child.file_name().into_string() {
            names.push(name);
        }
    }
    names.sort();
    Some(names)
}

fn is_apple_name(name: &str) -> bool {
    let lower: String = name.to_ascii_lowercase();
    is_apple_identifier(&lower)
        || lower.starts_with("group.com.apple.")
        || lower.contains(".com.apple.")
        || lower.starts_with("systemgroup.")
}

fn unix_seconds(time: SystemTime) -> Option<i64> {
    time.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
}

#[must_use]
pub fn orphan_report(
    request: &OrphanRequest<'_>,
    cancel: &CancellationToken,
    clock: &dyn ScanClock,
) -> OrphanReport {
    let claims: Claims = Claims::of(request.inventory);
    let gate: Option<ConsentGate> =
        LosslessPath::from_path(request.home)
            .ok()
            .map(|home| ConsentGate {
                home,
                full_disk_access: request.full_disk_access,
                left_out: Vec::new(),
            });
    let budget: MeasureBudget = MeasureBudget::start(request.limits);
    let cutoff: Option<SystemTime> = request.now.checked_sub(request.quiet);
    let mut report = OrphanReport {
        locations: Vec::new(),
        entries: Vec::new(),
        recent_left_out: 0,
        truncated: false,
        quiet_period_s: request.quiet.as_secs(),
        launch_services: LaunchServicesState::Read,
        launch_services_claimed: 0,
        note: ORPHAN_NOTE,
    };
    for location in ORPHAN_LOCATIONS {
        let path: PathBuf = request.home.join(location.directory());
        let mut reading = LocationReading {
            location,
            path: path.clone(),
            outcome: LocationOutcome::Examined,
            truncated: false,
        };
        if location.is_guarded() && !request.full_disk_access.opens_gated_areas() {
            reading.outcome = LocationOutcome::ConsentRequired;
            report.locations.push(reading);
            continue;
        }
        let Some(names) = child_names(&path, &mut reading) else {
            report.locations.push(reading);
            continue;
        };
        for name in names {
            if !has_identifier_form(&name) || is_apple_name(&name) || claims.claims(&name) {
                continue;
            }
            let entry_path: PathBuf = path.join(&name);
            let Ok(metadata) = std::fs::symlink_metadata(&entry_path) else {
                continue;
            };
            if !(metadata.is_dir() || metadata.is_file()) {
                continue;
            }
            let modified: Option<SystemTime> = metadata.modified().ok();
            let quiet: bool = match (modified, cutoff) {
                (Some(modified), Some(cutoff)) => modified <= cutoff,
                _ => false,
            };
            if !quiet {
                report.recent_left_out += 1;
                continue;
            }
            if launch_services_claims(request.launch_services, &name, &mut report.launch_services) {
                report.launch_services_claimed += 1;
                continue;
            }
            if report.entries.len() >= MAX_ORPHAN_ENTRIES {
                report.truncated = true;
                continue;
            }
            let size: SizeReading = if request.measure {
                measure(&entry_path, gate.as_ref(), &budget, cancel, clock)
            } else {
                SizeReading::Unavailable {
                    cause: SizeUnavailable::NotMeasured,
                }
            };
            report.entries.push(OrphanEntry {
                path: entry_path,
                location,
                name,
                modified_unix_s: modified.and_then(unix_seconds),
                size,
                evidence: ORPHAN_EVIDENCE,
            });
        }
        report.locations.push(reading);
    }
    report
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::apps::read_inventory;
    use crate::apps::tests::{FakeSignatures, Fixture, make_bundle, make_data};
    use crate::scan::WallScanClock;

    #[derive(Debug)]
    struct FakeLaunchServices(Option<&'static str>);

    impl LaunchServices for FakeLaunchServices {
        fn registered(&self, identifier: &str) -> Option<bool> {
            self.0.map(|known| known.eq_ignore_ascii_case(identifier))
        }
    }

    fn age(path: &Path, days: u64) {
        let time: SystemTime = SystemTime::now() - Duration::from_secs(days * 86_400);
        std::fs::File::open(path)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(time))
            .unwrap();
    }

    #[test]
    fn only_an_old_unclaimed_entry_with_an_identifier_name_is_listed() {
        let fixture = Fixture::new();
        let bundle: PathBuf = fixture.applications.join("Owned.app");
        make_bundle(&bundle, Some("com.example.Owned"), "Owned");
        let mut signatures = FakeSignatures(BTreeMap::new());
        signatures.0.insert(
            bundle,
            crate::apps::SignatureReading::Read {
                team_identifier: Some("ABCDE12345".to_owned()),
                platform: false,
                app_groups: vec!["group.com.example.shared".to_owned()],
            },
        );
        let inventory: Inventory = read_inventory(
            &fixture.request(FullDiskAccess::Granted),
            &signatures,
            &CancellationToken::new(),
            &WallScanClock,
        );
        let entries: [(&str, u64); 8] = [
            ("Caches/com.example.Registered.helper", 90),
            ("Caches/com.example.Owned", 90),
            ("Caches/com.example.Owned.helper", 90),
            ("Caches/com.example.Gone", 90),
            ("Application Support/com.example.Recent", 1),
            ("Caches/com.apple.Something", 90),
            ("Group Containers/group.com.example.shared", 90),
            ("Caches/NotAnIdentifier", 90),
        ];
        for (relative, days) in entries {
            let path: PathBuf = fixture.library(relative);
            make_data(&path);
            age(&path, days);
        }
        let report: OrphanReport = orphan_report(
            &OrphanRequest {
                home: &fixture.home,
                inventory: &inventory,
                full_disk_access: FullDiskAccess::Granted,
                now: SystemTime::now(),
                quiet: DEFAULT_ORPHAN_QUIET,
                measure: true,
                limits: MeasureLimits::default(),
                launch_services: &FakeLaunchServices(Some("com.example.Registered")),
            },
            &CancellationToken::new(),
            &WallScanClock,
        );
        let names: Vec<&str> = report
            .entries
            .iter()
            .map(|entry| entry.name.as_str())
            .collect();
        assert_eq!(names, ["com.example.Gone"]);
        assert_eq!(report.recent_left_out, 1);
        assert_eq!(report.launch_services_claimed, 1);
        assert_eq!(report.launch_services, LaunchServicesState::Read);
        assert_eq!(report.entries[0].evidence, ORPHAN_EVIDENCE);
        assert!(report.entries[0].size.allocated().is_some());

        let without_access: OrphanReport = orphan_report(
            &OrphanRequest {
                home: &fixture.home,
                inventory: &inventory,
                full_disk_access: FullDiskAccess::NotGranted,
                now: SystemTime::now(),
                quiet: DEFAULT_ORPHAN_QUIET,
                measure: false,
                limits: MeasureLimits::default(),
                launch_services: &FakeLaunchServices(None),
            },
            &CancellationToken::new(),
            &WallScanClock,
        );
        assert_eq!(
            without_access.launch_services,
            LaunchServicesState::Unavailable
        );
        assert!(
            without_access
                .locations
                .iter()
                .filter(|reading| reading.location.is_guarded())
                .all(|reading| reading.outcome == LocationOutcome::ConsentRequired)
        );
    }
}
