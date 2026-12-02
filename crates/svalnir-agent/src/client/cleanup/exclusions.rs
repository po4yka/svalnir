//! The path exclusions of the configuration in effect, with their measured
//! sizes, for the exclusion list of `svalnir config exclusions list` and of
//! the GPUI client (`docs/POLICY_SPEC.md` section 12, "Path exclusions
//! editor").
//!
//! The measurement is read-only and bounded: it scans each existing path
//! with an entry bound and stops at the cancellation.

use std::path::{Path, PathBuf};

use serde::Serialize;
use svalnir_core::config::{Exclusion, ExclusionScope, ValidatedConfig, exclusions};
use svalnir_core::id::ScanId;
use svalnir_core::quantity::EntryCount;

use crate::scan::{
    CancellationToken, ConsentGate, NoObserver, ScanClock, ScanCompletion, ScanLimits, ScanRequest,
    run_scan,
};
use svalnir_core::file::LosslessPath;

/// The most entries that the measurement of one exclusion examines.
pub const MEASURE_ENTRY_LIMIT: u64 = 200_000;

/// The measured size of one exclusion, or the reason that it has none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ExclusionSize {
    /// The allocated bytes below the path.
    Measured {
        /// The allocated bytes.
        allocated_bytes: u64,
        /// False when the entry bound stopped the measurement: the size is
        /// a lower bound.
        complete: bool,
    },
    /// No size: the stable reason.
    Unavailable {
        /// The reason, for example `path_absent`.
        reason: String,
    },
}

/// One exclusion of the configuration in effect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExclusionRow {
    /// The path as the configuration gives it.
    pub path: String,
    /// The path with the home directory expanded, when it can be.
    pub expanded: Option<String>,
    /// The list that has the path.
    pub scope: ExclusionScope,
    /// True for a personal folder of the template default, which the
    /// editor cannot remove.
    pub default_protection: bool,
    /// The measured size, or the reason for no size.
    pub size: ExclusionSize,
}

fn unavailable(reason: &str) -> ExclusionSize {
    ExclusionSize::Unavailable {
        reason: reason.to_owned(),
    }
}

/// The allocated size of `path`, bounded by [`MEASURE_ENTRY_LIMIT`]. A
/// path in a consent-gated area that `gate` keeps closed has no size
/// (`consent_required`), and nothing in it is read.
#[must_use]
pub fn measure(
    path: &Path,
    gate: Option<&ConsentGate>,
    clock: &dyn ScanClock,
    cancel: &CancellationToken,
) -> ExclusionSize {
    let closed: bool = gate.is_some_and(|gate| {
        LosslessPath::from_path(path).map_or(true, |path| {
            gate.closed_area_containing(path.as_bytes()).is_some()
        })
    });
    if closed {
        return unavailable("consent_required");
    }
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return unavailable("path_absent");
    };
    if metadata.file_type().is_symlink() {
        return unavailable("symbolic_link");
    }
    if metadata.is_file() {
        use std::os::unix::fs::MetadataExt as _;
        return ExclusionSize::Measured {
            allocated_bytes: metadata.blocks().saturating_mul(512),
            complete: true,
        };
    }
    let (Ok(scan_id), Ok(root)) = (ScanId::new("scan_exclusion"), LosslessPath::from_path(path))
    else {
        return unavailable("path_not_representable");
    };
    let request: ScanRequest = ScanRequest {
        scan_id,
        root,
        limits: ScanLimits {
            max_entries: EntryCount::new(MEASURE_ENTRY_LIMIT),
            max_largest_files: 1,
            max_largest_directories: 1,
            ..ScanLimits::default()
        },
        volume: None,
        // The size is the only figure of an exclusion: no category totals.
        categories: None,
        consent: gate.cloned(),
        deferred: Vec::new(),
    };
    match run_scan(&request, cancel, clock, &mut NoObserver) {
        Ok(result) => match result.completion {
            ScanCompletion::Cancelled => unavailable("measurement_cancelled"),
            completion => ExclusionSize::Measured {
                allocated_bytes: result.totals.allocated_bytes.get(),
                complete: completion == ScanCompletion::Finished,
            },
        },
        Err(_) => unavailable("measurement_failed"),
    }
}

/// Each exclusion of `config`, with its size when `measure_sizes` is true.
/// `home` expands a path that starts with `~`.
#[must_use]
pub fn exclusion_rows(
    config: &ValidatedConfig,
    home: Option<&Path>,
    gate: Option<&ConsentGate>,
    measure_sizes: bool,
    clock: &dyn ScanClock,
    cancel: &CancellationToken,
) -> Vec<ExclusionRow> {
    exclusions(config)
        .into_iter()
        .map(|exclusion: Exclusion| {
            let expanded: Option<PathBuf> = home.and_then(|home| exclusion.path.expand(home).ok());
            let size: ExclusionSize = match (&expanded, measure_sizes) {
                (None, _) => unavailable("home_directory_unavailable"),
                (Some(_), false) => unavailable("not_measured"),
                (Some(path), true) => measure(path, gate, clock, cancel),
            };
            ExclusionRow {
                path: exclusion.path.to_string(),
                expanded: expanded.map(|path| path.display().to_string()),
                scope: exclusion.scope,
                default_protection: exclusion.default_protection,
                size,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::WallScanClock;
    use svalnir_core::config::parse_and_validate;

    #[test]
    fn each_exclusion_has_a_size_or_the_reason_for_none() {
        let directory = tempfile::tempdir().unwrap();
        let home: PathBuf = std::fs::canonicalize(directory.path()).unwrap();
        std::fs::create_dir_all(home.join("Documents/inner")).unwrap();
        std::fs::write(home.join("Documents/inner/file.txt"), [1_u8; 8192]).unwrap();
        let config = parse_and_validate("schema_version = 1\n")
            .result
            .unwrap_or_else(|_| panic!("the template is valid"));
        let rows: Vec<ExclusionRow> = exclusion_rows(
            &config,
            Some(&home),
            None,
            true,
            &WallScanClock,
            &CancellationToken::new(),
        );
        let documents = rows.iter().find(|row| row.path == "~/Documents").unwrap();
        assert!(documents.default_protection);
        assert_eq!(documents.scope, ExclusionScope::ManualAndAutomatic);
        assert!(
            matches!(documents.size, ExclusionSize::Measured { allocated_bytes, complete: true } if allocated_bytes >= 8192),
            "{documents:?}"
        );
        let movies = rows.iter().find(|row| row.path == "~/Movies").unwrap();
        assert_eq!(movies.size, unavailable("path_absent"));
        let unknown_home: Vec<ExclusionRow> = exclusion_rows(
            &config,
            None,
            None,
            true,
            &WallScanClock,
            &CancellationToken::new(),
        );
        assert!(
            unknown_home
                .iter()
                .all(|row| row.size == unavailable("home_directory_unavailable"))
        );
        // With a closed consent gate, a gated personal folder (iCloud
        // Drive) is not read; an other folder is measured.
        let gate = ConsentGate {
            home: LosslessPath::from_path(&home).unwrap(),
            full_disk_access: crate::scan::FullDiskAccess::NotGranted,
            left_out: Vec::new(),
        };
        let gated: Vec<ExclusionRow> = exclusion_rows(
            &config,
            Some(&home),
            Some(&gate),
            true,
            &WallScanClock,
            &CancellationToken::new(),
        );
        let icloud = gated
            .iter()
            .find(|row| row.path == "~/Library/Mobile Documents")
            .unwrap();
        assert_eq!(icloud.size, unavailable("consent_required"));
        let documents = gated.iter().find(|row| row.path == "~/Documents").unwrap();
        assert!(
            matches!(documents.size, ExclusionSize::Measured { .. }),
            "{documents:?}"
        );
    }
}
