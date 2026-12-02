//! The reading of the Trash of the user (`docs/RESOURCE_MODEL.md` section 7,
//! "Trash reading").
//!
//! The reading is a bounded, read-only scan of `~/.Trash` and, when it
//! exists, of the Trash of iCloud Drive. Each location has the number of its
//! top-level entries, its allocated bytes, and its private allocated bytes
//! when the volume reports them, with the time of the scan. The figures are
//! allocated storage that a removal from the Trash can return: they are not
//! reclaimed capacity and not a reclaim estimate, and a consumer must not
//! add them to either.
//!
//! The reading opens no consent-gated area without Full Disk Access
//! (`docs/RESOURCE_MODEL.md` section 8, "Consent-gated areas"): a Trash in a
//! closed area is unavailable with the cause `consent_required`. A failed
//! reading is unavailable, and a reading that a bound stopped is partial;
//! neither is zero.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::Serialize;
use svalnir_core::file::LosslessPath;
use svalnir_core::id::ScanId;
use svalnir_core::observation::Coverage;
use svalnir_core::quantity::{Bytes, EntryCount};
use svalnir_core::time::WallTime;

use crate::scan::{
    CancellationToken, ConsentGate, PrivateBytes, ScanClock, ScanCompletion, ScanError, ScanLimits,
    ScanObserver, ScanRequest, ScanResult, run_scan,
};

/// The label of each Trash figure.
pub const TRASH_LABEL: &str = "in Trash";

/// The statement of the reading about its figures.
pub const TRASH_NOTE: &str = "Allocated storage in the Trash, which a removal from the Trash can return. It is not reclaimed capacity and not a reclaim estimate.";

/// The name that Finder writes in a folder. It is not an entry of the Trash
/// for a person, so the count of top-level entries leaves it out; its bytes
/// are in the totals.
const FINDER_METADATA: &str = ".DS_Store";

/// The path of the Trash of the user, relative to the home directory.
const HOME_TRASH: &str = ".Trash";
/// The iCloud Drive folder, relative to the home directory. It is a
/// consent-gated area.
const ICLOUD_DRIVE: &str = "Library/Mobile Documents";
/// The Trash of iCloud Drive, relative to the home directory.
const ICLOUD_TRASH: &str = "Library/Mobile Documents/com~apple~CloudDocs/.Trash";

/// A Trash location of the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TrashLocation {
    /// `~/.Trash`, the Trash of the user on the startup data volume.
    Home,
    /// The Trash of iCloud Drive.
    IcloudDrive,
}

impl TrashLocation {
    /// The name for a person.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Home => "Trash",
            Self::IcloudDrive => "iCloud Drive Trash",
        }
    }
}

/// The bounds of one Trash reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrashLimits {
    /// The largest number of names that the scan of one location examines.
    pub max_entries: EntryCount,
    /// The deepest directory level that the scan opens.
    pub max_depth: u32,
    /// The longest time of the scan of one location. The scan stops at the
    /// next name after this time and its figures are partial.
    pub max_duration: Duration,
}

impl Default for TrashLimits {
    fn default() -> Self {
        Self {
            max_entries: EntryCount::new(250_000),
            max_depth: 256,
            max_duration: Duration::from_secs(10),
        }
    }
}

/// Why a Trash location has no figures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TrashUnavailable {
    /// The location is in a consent-gated area and the process does not
    /// have Full Disk Access. The reading did not open it.
    ConsentRequired,
    /// The location does not exist.
    Absent,
    /// The location is not a directory.
    NotDirectory,
    /// The location cannot be opened or measured.
    RootUnavailable,
    /// This build has no scanner for the operating system.
    Unsupported,
}

/// The figures of one Trash location, or why it has none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum TrashFigures {
    /// The scan measured the location. With a partial coverage, each figure
    /// is a lower bound.
    Measured {
        /// `complete`, or `partial` when a bound stopped the scan or a part
        /// could not be measured.
        coverage: Coverage,
        /// How the scan ended.
        completion: ScanCompletion,
        /// Whether the time bound stopped the scan.
        time_limit_reached: bool,
        /// The number of top-level entries, with no `.DS_Store`.
        top_level_entries: EntryCount,
        /// The allocated bytes below the location.
        allocated_bytes: Bytes,
        /// The private allocated bytes, or why they are unavailable.
        private_allocated_bytes: PrivateBytes,
        /// The number of names that the scan examined.
        entries_examined: EntryCount,
    },
    /// The location has no figures.
    Unavailable {
        /// Why.
        cause: TrashUnavailable,
        /// The error text, when there is one.
        detail: Option<String>,
    },
}

impl TrashFigures {
    /// The allocated bytes, when the location was measured.
    pub fn allocated_bytes(&self) -> Option<Bytes> {
        match self {
            Self::Measured {
                allocated_bytes, ..
            } => Some(*allocated_bytes),
            Self::Unavailable { .. } => None,
        }
    }

    /// Whether the figures are a lower bound.
    pub fn is_partial(&self) -> bool {
        matches!(
            self,
            Self::Measured {
                coverage: Coverage::Partial | Coverage::Unknown,
                ..
            }
        )
    }
}

/// The reading of one Trash location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrashReading {
    /// The location.
    pub location: TrashLocation,
    /// The path of the location, for a person.
    pub path: String,
    /// [`TRASH_LABEL`].
    pub label: &'static str,
    /// When the scan finished, by the wall clock, when it is known.
    pub sampled_at: Option<WallTime>,
    /// The figures, or why there are none.
    pub figures: TrashFigures,
}

/// The Trash reading of the user: one reading of each location that exists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrashReport {
    /// [`TRASH_LABEL`].
    pub label: &'static str,
    /// [`TRASH_NOTE`].
    pub note: &'static str,
    /// The readings: `~/.Trash` first, then the Trash of iCloud Drive when
    /// it exists or when the gate does not let the reading see it.
    pub readings: Vec<TrashReading>,
}

impl TrashReport {
    /// The sum of the allocated bytes of the measured locations, with
    /// whether the sum is complete: `false` when a location is unavailable
    /// or partial. `None` when no location was measured.
    pub fn allocated_total(&self) -> Option<(Bytes, bool)> {
        let mut total: u64 = 0;
        let mut complete: bool = true;
        let mut any: bool = false;
        for reading in &self.readings {
            match reading.figures.allocated_bytes() {
                Some(bytes) => {
                    any = true;
                    total = total.saturating_add(bytes.get());
                    complete &= !reading.figures.is_partial();
                }
                None => complete = false,
            }
        }
        any.then_some((Bytes::new(total), complete))
    }
}

/// Counts the top-level entries and stops the scan at the time bound or at
/// a cancellation of the caller.
struct TrashObserver<'a> {
    root: &'a Path,
    top_level: u64,
    deadline: Option<Instant>,
    outer: &'a CancellationToken,
    inner: &'a CancellationToken,
    time_limit_reached: bool,
}

impl ScanObserver for TrashObserver<'_> {
    fn entry_listed(&mut self, path: &Path) {
        if path.parent() == Some(self.root)
            && path.file_name().is_some_and(|name| name != FINDER_METADATA)
        {
            self.top_level = self.top_level.saturating_add(1);
        }
        if self.outer.is_cancelled() {
            self.inner.cancel();
        }
        if self
            .deadline
            .is_none_or(|deadline| Instant::now() >= deadline)
        {
            self.time_limit_reached = true;
            self.inner.cancel();
        }
    }
}

/// The scan identity of a Trash reading. The reading saves no scan.
fn scan_id() -> Option<ScanId> {
    ScanId::new("trash_reading").ok()
}

/// The figures of a scan error.
fn unavailable_of(error: &ScanError) -> TrashFigures {
    let cause: TrashUnavailable = match error {
        ScanError::RootConsentRequired { .. } => TrashUnavailable::ConsentRequired,
        ScanError::RootNotDirectory => TrashUnavailable::NotDirectory,
        ScanError::RootUnavailable(io) if io.kind() == std::io::ErrorKind::NotFound => {
            TrashUnavailable::Absent
        }
        ScanError::Unsupported => TrashUnavailable::Unsupported,
        _ => TrashUnavailable::RootUnavailable,
    };
    TrashFigures::Unavailable {
        cause,
        detail: Some(error.to_string()),
    }
}

/// Scans one Trash location within the bounds.
fn read_location(
    location: TrashLocation,
    root: &Path,
    gate: &ConsentGate,
    limits: &TrashLimits,
    cancel: &CancellationToken,
    clock: &dyn ScanClock,
) -> TrashReading {
    let reading = |figures: TrashFigures, sampled_at: Option<WallTime>| TrashReading {
        location,
        path: root.display().to_string(),
        label: TRASH_LABEL,
        sampled_at,
        figures,
    };
    let (Ok(lossless), Some(scan_id)) = (LosslessPath::from_path(root), scan_id()) else {
        return reading(
            TrashFigures::Unavailable {
                cause: TrashUnavailable::RootUnavailable,
                detail: Some("the path is not a valid path".to_owned()),
            },
            None,
        );
    };
    let request: ScanRequest = ScanRequest {
        scan_id,
        root: lossless,
        limits: ScanLimits {
            max_depth: limits.max_depth,
            max_entries: limits.max_entries,
            max_largest_files: 0,
            max_largest_directories: 0,
            max_recognized_locations: 0,
            ..ScanLimits::default()
        },
        volume: None,
        categories: None,
        consent: Some(gate.clone()),
        deferred: Vec::new(),
    };
    let inner: CancellationToken = CancellationToken::new();
    let mut observer: TrashObserver<'_> = TrashObserver {
        root,
        top_level: 0,
        deadline: Instant::now().checked_add(limits.max_duration),
        outer: cancel,
        inner: &inner,
        time_limit_reached: false,
    };
    match run_scan(&request, &inner, clock, &mut observer) {
        Err(error) => reading(unavailable_of(&error), clock.now().wall),
        Ok(result) => {
            let result: ScanResult = result;
            reading(
                TrashFigures::Measured {
                    coverage: result.coverage.clone(),
                    completion: result.completion,
                    time_limit_reached: observer.time_limit_reached,
                    top_level_entries: EntryCount::new(observer.top_level),
                    allocated_bytes: result.totals.allocated_bytes,
                    private_allocated_bytes: result.private_allocation.bytes,
                    entries_examined: result.entries_examined,
                },
                result.finished.wall,
            )
        }
    }
}

/// Whether a path exists, read with `lstat` only: the call opens no
/// directory.
fn exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// Reads the Trash of the user below the home directory of `gate`.
///
/// `~/.Trash` always has a reading. The Trash of iCloud Drive has one when
/// it exists; without Full Disk Access the reading does not look into the
/// iCloud Drive folder, so it has a reading with `consent_required` when
/// that folder exists. The reading writes nothing.
pub fn read_trash(
    gate: &ConsentGate,
    limits: &TrashLimits,
    cancel: &CancellationToken,
    clock: &dyn ScanClock,
) -> TrashReport {
    let home: PathBuf = gate.home.to_path_buf();
    let mut readings: Vec<TrashReading> = vec![read_location(
        TrashLocation::Home,
        &home.join(HOME_TRASH),
        gate,
        limits,
        cancel,
        clock,
    )];
    let icloud: PathBuf = home.join(ICLOUD_TRASH);
    let look: bool = if gate
        .closed_area_containing(icloud.as_os_str().as_encoded_bytes())
        .is_some()
    {
        // The reading may not look below the gated folder; the folder
        // itself is a name in the home directory.
        exists(&home.join(ICLOUD_DRIVE))
    } else {
        exists(&icloud)
    };
    if look {
        readings.push(read_location(
            TrashLocation::IcloudDrive,
            &icloud,
            gate,
            limits,
            cancel,
            clock,
        ));
    }
    TrashReport {
        label: TRASH_LABEL,
        note: TRASH_NOTE,
        readings,
    }
}
