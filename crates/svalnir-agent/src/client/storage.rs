//! The storage context that the clients share for a scan: the context of
//! the storage classifier (`docs/RESOURCE_MODEL.md` section 8, "Storage
//! categories"), so that `svalnir scan` and the scan of the window give the
//! same category totals for the same configuration.

use std::path::Path;

use svalnir_core::config::{GuardedFolder, ValidatedConfig};
use svalnir_core::file::LosslessPath;
use svalnir_core::id::ScanId;
use svalnir_core::process::Uid;
use svalnir_core::storage::ClassifierContext;
use svalnir_core::time::WallTime;

use crate::rules::projects::storage_layouts;
use crate::scan::{SCAN_RESULT_SCHEMA_VERSION, ScanResult};
use crate::store::{
    DirectoryRow, QueryLimit, RetentionPolicy, ScanQuery, ScanRecord, Store, StoreError,
    StoreOptions,
};

/// The number of the newest saved scans that [`newest_saved_scan`] reads.
pub const SAVED_SCAN_SEARCH_LIMIT: u32 = 20;

/// The context of the storage classifier: `home` (the home directory of the
/// account record), `user`, and the search roots and the layouts of
/// `[cleanup.projects]` of `config`. With no configuration, the context has
/// no search root and no configured layout; the built-in layouts apply.
#[must_use]
pub fn classifier_context(
    home: Option<&Path>,
    user: Uid,
    config: Option<&ValidatedConfig>,
) -> ClassifierContext {
    let lossless = |path: &Path| LosslessPath::from_path(path).ok();
    let (search_roots, layouts) = match config {
        Some(config) => {
            let projects = &config.cleanup().projects;
            let roots: Vec<LosslessPath> = match home {
                Some(home) => projects
                    .search_roots
                    .iter()
                    .filter_map(|relative| lossless(&home.join(relative)))
                    .collect(),
                None => Vec::new(),
            };
            (roots, storage_layouts(&projects.layouts))
        }
        None => (Vec::new(), storage_layouts(&[])),
    };
    ClassifierContext {
        home: home.and_then(lossless),
        user: Some(user),
        search_roots,
        layouts,
    }
}

/// The choice of `[scan].guarded_folders` (`docs/POLICY_SPEC.md` section
/// 3, "Guarded folders of a scan").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FolderChoice {
    /// The configuration in effect gives the key: the folders that a scan
    /// opens.
    Chosen(Vec<GuardedFolder>),
    /// No revision is in effect, or it has no key: each folder is left out.
    NotChosen,
}

impl FolderChoice {
    /// The choice of `config`; no configuration is no choice.
    #[must_use]
    pub fn of(config: Option<&ValidatedConfig>) -> Self {
        match config {
            Some(config) if config.guarded_folders_chosen() => {
                Self::Chosen(config.scan().guarded_folders.clone())
            }
            _ => Self::NotChosen,
        }
    }

    /// The folders that a scan opens.
    #[must_use]
    pub fn included(&self) -> &[GuardedFolder] {
        match self {
            Self::Chosen(folders) => folders,
            Self::NotChosen => &[],
        }
    }

    /// The folders that a scan leaves out.
    #[must_use]
    pub fn left_out(&self) -> Vec<GuardedFolder> {
        GuardedFolder::ALL
            .into_iter()
            .filter(|folder| !self.included().contains(folder))
            .collect()
    }
}

/// The choice of the guarded folders of the revision in effect, from the
/// journal of `state_directory`, which this function opens read-only and
/// never creates. No journal or no revision is no choice.
///
/// # Errors
///
/// Returns the reason when the journal or the text of the revision in
/// effect cannot be read. A caller then leaves out each folder.
pub fn folder_choice_in_effect(state_directory: &Path) -> Result<FolderChoice, String> {
    let path = crate::runtime::journal_path(state_directory);
    let journal = match crate::observe::open_existing_journal_read_only(&path) {
        Ok(Some(journal)) => journal,
        Ok(None) => return Ok(FolderChoice::NotChosen),
        Err(error) => return Err(format!("the journal cannot be read: {error}")),
    };
    let stored = crate::observe::read_authority(&journal, crate::observe::current_uid())
        .map_err(|error| format!("the authority record cannot be read: {error}"))?;
    match super::active_config(&journal, &stored.state) {
        Ok(active) => Ok(FolderChoice::of(Some(&active.config))),
        Err(super::ActiveConfigError::NoActiveRevision) => Ok(FolderChoice::NotChosen),
        Err(error) => Err(format!(
            "the configuration in effect cannot be read: {error}"
        )),
    }
}

/// The configuration of the revision in effect, read from an existing
/// journal of `state_directory`, which this function never creates. No
/// journal or no revision is `None`.
///
/// # Errors
///
/// Returns the reason when the journal or the text of the revision in
/// effect cannot be read.
pub fn config_in_effect(state_directory: &Path) -> Result<Option<ValidatedConfig>, String> {
    let path = crate::runtime::journal_path(state_directory);
    let journal = match crate::observe::open_existing_journal_read_only(&path) {
        Ok(Some(journal)) => journal,
        Ok(None) => return Ok(None),
        Err(error) => return Err(format!("the journal cannot be read: {error}")),
    };
    let stored = crate::observe::read_authority(&journal, crate::observe::current_uid())
        .map_err(|error| format!("the authority record cannot be read: {error}"))?;
    match super::active_config(&journal, &stored.state) {
        Ok(active) => Ok(Some(active.config)),
        Err(super::ActiveConfigError::NoActiveRevision) => Ok(None),
        Err(error) => Err(format!(
            "the configuration in effect cannot be read: {error}"
        )),
    }
}

/// The options and the retention of the catalog store for a saved scan:
/// the `[history]` limits of the configuration template, because a scan
/// has no effective revision of its own (`docs/INTERFACES.md` section 4,
/// "Catalog store"). `svalnir scan --save` and the window use them.
#[must_use]
pub fn catalog_limits() -> (StoreOptions, Option<RetentionPolicy>) {
    let template = svalnir_core::config::parse_and_validate("schema_version = 1\n");
    match template.config() {
        Some(config) => {
            let history = config.history();
            (
                StoreOptions {
                    max_database_size: Some(history.max_database_size),
                    ..StoreOptions::default()
                },
                Some(RetentionPolicy::for_history(
                    history.retention,
                    history.max_database_size,
                )),
            )
        }
        None => (StoreOptions::default(), None),
    }
}

/// The record of `result` for the catalog store: its identity, its root,
/// its wall-clock times (`now` when the scan has none), and its JSON text.
///
/// # Errors
///
/// Returns the error of the encoding.
pub fn scan_record(result: &ScanResult, now: WallTime) -> Result<ScanRecord, serde_json::Error> {
    let finished_at: WallTime = result.finished.wall.unwrap_or(now);
    Ok(ScanRecord {
        scan_id: result.scan_id.clone(),
        root: result.root.clone(),
        started_at: result.started.wall.unwrap_or(finished_at),
        finished_at,
        result_json: serde_json::to_string(result)?,
    })
}

/// The rows of the directory index of `result` for the catalog store
/// (`docs/RESOURCE_MODEL.md` section 8, "Directory index"). Empty when the
/// scan kept no index.
#[must_use]
pub fn index_rows(result: &ScanResult) -> Vec<DirectoryRow> {
    result
        .index
        .iter()
        .enumerate()
        .filter_map(|(position, directory)| {
            Some(DirectoryRow {
                position: u32::try_from(position).ok()?,
                parent: directory.parent,
                name: directory.name.clone(),
                logical_bytes: directory.logical_bytes,
                allocated_bytes: directory.allocated_bytes,
                entries: directory.entries,
                file_logical_bytes: directory.file_logical_bytes,
                file_allocated_bytes: directory.file_allocated_bytes,
                files: directory.files,
                subdirectories: directory.subdirectories,
                modified: directory.modified,
                category: directory.category.map(|category| category.id().to_owned()),
                partial: directory.partial,
            })
        })
        .collect()
}

/// Saves `result` and its directory index in `store` in one transaction.
///
/// # Errors
///
/// Returns the error of the encoding, or the error of
/// [`Store::insert_scan_with_index`].
pub fn save_scan(
    store: &mut Store,
    result: &ScanResult,
    now: WallTime,
) -> Result<(), SaveScanError> {
    let record: ScanRecord = scan_record(result, now).map_err(SaveScanError::Encode)?;
    insert_with_index(store, &record, &index_rows(result))
        .map(|_| ())
        .map_err(SaveScanError::Store)
}

/// The largest number of older saved scans that one save deletes to make
/// room for a new scan.
const MAX_SCANS_DELETED_FOR_ROOM: usize = 64;

/// Saves `record` with the rows of its directory index in one transaction.
///
/// When the size limit of the store refuses the save, the oldest saved
/// scans are deleted one at a time, at most
/// [`MAX_SCANS_DELETED_FOR_ROOM`], and the save is tried again: a new scan
/// replaces an older one, and the metric samples stay. With no older scan
/// left, the record is saved with no index, and a reader of the record
/// finds no row of its index. Returns whether the index was saved.
///
/// # Errors
///
/// Returns the error of [`Store::insert_scan_with_index`], or of
/// [`Store::insert_scan`] for the save with no index.
pub fn insert_with_index(
    store: &mut Store,
    record: &ScanRecord,
    rows: &[DirectoryRow],
) -> Result<bool, StoreError> {
    let mut deleted: usize = 0;
    loop {
        let saved: Result<bool, StoreError> = if rows.is_empty() {
            store.insert_scan(record).map(|()| false)
        } else {
            store.insert_scan_with_index(record, rows).map(|()| true)
        };
        match saved {
            Err(StoreError::Full(_))
                if deleted < MAX_SCANS_DELETED_FOR_ROOM && store.delete_oldest_scan()? > 0 =>
            {
                deleted += 1;
            }
            Err(StoreError::Full(_)) if !rows.is_empty() => {
                store.insert_scan(record)?;
                return Ok(false);
            }
            other => return other,
        }
    }
}

/// Why a scan was not saved.
#[derive(Debug, thiserror::Error)]
pub enum SaveScanError {
    /// The result did not encode as JSON.
    #[error("the scan result does not encode: {0}")]
    Encode(#[source] serde_json::Error),
    /// The store refused the record or failed.
    #[error(transparent)]
    Store(StoreError),
}

/// A saved scan record with its decoded result.
#[derive(Debug, Clone)]
pub struct SavedScan {
    /// The identifier of the scan.
    pub scan_id: ScanId,
    /// The root of the scan.
    pub root: LosslessPath,
    /// The wall-clock time at which the scan started.
    pub started_at: WallTime,
    /// The wall-clock time at which the scan finished or stopped.
    pub finished_at: WallTime,
    /// The result of the scan.
    pub result: ScanResult,
}

/// Why a saved scan cannot be read.
#[derive(Debug)]
pub enum SavedScanError {
    /// The store failed.
    Store(StoreError),
    /// The record has another schema version, or does not decode: there is
    /// no migration of a saved scan.
    Unreadable,
}

/// The saved scan `scan_id` of `store`, with the schema version of this
/// build. `Ok(None)` when the store has no record with the identifier.
///
/// # Errors
///
/// Returns [`SavedScanError`] when the store fails or the record cannot be
/// read by this build.
pub fn saved_scan(store: &Store, scan_id: &ScanId) -> Result<Option<SavedScan>, SavedScanError> {
    let Some(record) = store.scan(scan_id).map_err(SavedScanError::Store)? else {
        return Ok(None);
    };
    let result: ScanResult = serde_json::from_str(&record.result_json)
        .ok()
        .filter(|result: &ScanResult| result.schema_version == SCAN_RESULT_SCHEMA_VERSION)
        .ok_or(SavedScanError::Unreadable)?;
    Ok(Some(SavedScan {
        scan_id: record.scan_id,
        root: record.root,
        started_at: record.started_at,
        finished_at: record.finished_at,
        result,
    }))
}

/// The newest saved scan of `store` with the schema version of this build,
/// among the [`SAVED_SCAN_SEARCH_LIMIT`] newest records by start time. With
/// `root`, only a scan of that root counts (the bytes are compared). A
/// record of another schema version or that does not decode is not read:
/// there is no migration of a saved scan.
///
/// # Errors
///
/// Returns the error of the store when the list of the scans cannot be read.
pub fn newest_saved_scan(
    store: &Store,
    root: Option<&LosslessPath>,
) -> Result<Option<SavedScan>, StoreError> {
    let limit: QueryLimit = QueryLimit::new(SAVED_SCAN_SEARCH_LIMIT)?;
    let summaries = store.scans(&ScanQuery::newest(limit))?;
    Ok(summaries
        .iter()
        .filter(|summary| root.is_none_or(|root| summary.root.as_bytes() == root.as_bytes()))
        .find_map(|summary| {
            let record = store.scan(&summary.scan_id).ok()??;
            let result: ScanResult = serde_json::from_str(&record.result_json).ok()?;
            (result.schema_version == SCAN_RESULT_SCHEMA_VERSION).then_some(())?;
            Some(SavedScan {
                scan_id: record.scan_id,
                root: record.root,
                started_at: record.started_at,
                finished_at: record.finished_at,
                result,
            })
        }))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use svalnir_core::config::{ValidatedConfig, parse_and_validate};
    use svalnir_core::process::Uid;

    use super::classifier_context;

    fn config(text: &str) -> ValidatedConfig {
        parse_and_validate(text)
            .config()
            .cloned()
            .expect("the fixture configuration is valid")
    }

    #[test]
    fn the_search_roots_of_the_configuration_are_below_the_home_directory() {
        let config: ValidatedConfig =
            config("schema_version = 1\n[cleanup.projects]\nsearch_roots = [\"GitHub\"]\n");
        let context =
            classifier_context(Some(Path::new("/Users/ada")), Uid::new(501), Some(&config));
        assert_eq!(
            context.home.as_ref().map(|home| home.as_bytes().to_vec()),
            Some(b"/Users/ada".to_vec())
        );
        assert_eq!(context.user, Some(Uid::new(501)));
        assert_eq!(context.search_roots.len(), 1);
        assert_eq!(context.search_roots[0].as_bytes(), b"/Users/ada/GitHub");
        assert_ne!(context.layouts.len(), 0);
    }

    fn saved(store: &mut crate::store::Store, root: &Path, id: &str, started: i64, version: u32) {
        use crate::scan::{CancellationToken, NoObserver, ScanLimits, ScanRequest, WallScanClock};
        use svalnir_core::file::LosslessPath;
        use svalnir_core::id::ScanId;
        use svalnir_core::time::WallTime;
        let request = ScanRequest {
            scan_id: ScanId::new(id).unwrap(),
            root: LosslessPath::from_path(root).unwrap(),
            limits: ScanLimits::default(),
            volume: None,
            categories: None,
            consent: None,
            deferred: Vec::new(),
        };
        let mut result = crate::scan::run_scan(
            &request,
            &CancellationToken::new(),
            &WallScanClock,
            &mut NoObserver,
        )
        .unwrap();
        result.schema_version = version;
        store
            .insert_scan(&crate::store::ScanRecord {
                scan_id: ScanId::new(id).unwrap(),
                root: LosslessPath::from_path(root).unwrap(),
                started_at: WallTime::from_unix(started, 0).unwrap(),
                finished_at: WallTime::from_unix(started + 1, 0).unwrap(),
                result_json: serde_json::to_string(&result).unwrap(),
            })
            .unwrap();
    }

    #[test]
    fn the_newest_scan_of_a_root_with_the_schema_version_of_this_build_is_read() {
        use crate::scan::SCAN_RESULT_SCHEMA_VERSION;
        use crate::store::{Store, StoreOptions};
        use svalnir_core::file::LosslessPath;
        let directory = tempfile::tempdir().unwrap();
        let first: std::path::PathBuf = directory.path().join("first");
        let second: std::path::PathBuf = directory.path().join("second");
        std::fs::create_dir(&first).unwrap();
        std::fs::create_dir(&second).unwrap();
        let mut store = Store::open_in_memory(&StoreOptions::default()).unwrap();
        assert!(super::newest_saved_scan(&store, None).unwrap().is_none());
        saved(
            &mut store,
            &first,
            "scan_old",
            1_000,
            SCAN_RESULT_SCHEMA_VERSION,
        );
        saved(
            &mut store,
            &second,
            "scan_other_root",
            2_000,
            SCAN_RESULT_SCHEMA_VERSION,
        );
        // The newest record of the root has another schema version: it is
        // not read, and the older record of the root is.
        saved(
            &mut store,
            &first,
            "scan_old_version",
            3_000,
            SCAN_RESULT_SCHEMA_VERSION - 1,
        );
        let root = LosslessPath::from_path(&first).unwrap();
        let newest = super::newest_saved_scan(&store, Some(&root))
            .unwrap()
            .unwrap();
        assert_eq!(newest.scan_id.as_str(), "scan_old");
        assert_eq!(newest.finished_at.unix_seconds(), 1_001);
        let any = super::newest_saved_scan(&store, None).unwrap().unwrap();
        assert_eq!(any.scan_id.as_str(), "scan_other_root");
    }

    #[test]
    fn the_choice_leaves_out_each_folder_that_it_does_not_include() {
        use super::FolderChoice;
        use svalnir_core::config::GuardedFolder;
        assert_eq!(FolderChoice::of(None), FolderChoice::NotChosen);
        assert_eq!(
            FolderChoice::NotChosen.left_out(),
            GuardedFolder::ALL.to_vec()
        );
        let template = config("schema_version = 1\n");
        assert_eq!(FolderChoice::of(Some(&template)), FolderChoice::NotChosen);
        let chosen = config("schema_version = 1\n[scan]\nguarded_folders = [\"documents\"]\n");
        let choice: FolderChoice = FolderChoice::of(Some(&chosen));
        assert_eq!(choice.included(), [GuardedFolder::Documents]);
        assert_eq!(
            choice.left_out(),
            [GuardedFolder::Desktop, GuardedFolder::Downloads]
        );
        let directory = tempfile::tempdir().unwrap();
        assert_eq!(
            super::folder_choice_in_effect(directory.path()),
            Ok(FolderChoice::NotChosen)
        );
        assert!(!crate::runtime::journal_path(directory.path()).exists());
    }

    #[test]
    fn no_configuration_gives_no_search_root_and_the_built_in_layouts() {
        let context = classifier_context(None, Uid::new(501), None);
        assert!(context.home.is_none());
        assert_eq!(context.search_roots.len(), 0);
        assert_eq!(
            context.layouts.len(),
            crate::rules::projects::storage_layouts(&[]).len()
        );
    }
}
