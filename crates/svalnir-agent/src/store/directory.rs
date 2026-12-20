//! The directory index of a saved scan (`docs/RESOURCE_MODEL.md` section 8,
//! "Directory index").
//!
//! The rows are values that the caller supplies; the store does not depend
//! on the scanner types. The deletion of a scan record deletes its rows.

use rusqlite::{OptionalExtension, Row, TransactionBehavior, params};
use svalnir_core::id::ScanId;
use svalnir_core::quantity::{Bytes, EntryCount};
use svalnir_core::time::WallTime;

use super::Store;
use super::error::StoreError;
use super::query::{QueryLimit, wall_from_parts, wall_parts};
use super::scan::{MAX_SCAN_RESULT_BYTES, ScanRecord};

const TABLE: &str = "scan_directory";

/// The largest number of rows of the index of one scan.
pub const MAX_INDEX_ROWS: usize = 200_000;

/// One directory of the index of a saved scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryRow {
    /// The position in the index; the root is 0.
    pub position: u32,
    /// The position of the parent; `None` only for the root.
    pub parent: Option<u32>,
    /// The name in the parent, with each byte; empty for the root.
    pub name: Vec<u8>,
    /// The logical total of the subtree.
    pub logical_bytes: Bytes,
    /// The allocated total of the subtree.
    pub allocated_bytes: Bytes,
    /// The names below the directory.
    pub entries: EntryCount,
    /// The logical bytes of the direct names that are not directories.
    pub file_logical_bytes: Bytes,
    /// The allocated bytes of the direct names that are not directories.
    pub file_allocated_bytes: Bytes,
    /// The number of direct names that are not directories.
    pub files: EntryCount,
    /// The number of direct names that are directories.
    pub subdirectories: EntryCount,
    /// `st_mtime` of the directory object.
    pub modified: Option<WallTime>,
    /// The identifier of the storage category, when the scan had one.
    pub category: Option<String>,
    /// Whether a region below the directory is missing.
    pub partial: bool,
    pub inode: Option<u64>,
    pub sums: Option<String>,
}

const COLUMNS: &str = "position, parent, name, logical_bytes, allocated_bytes, entries, \
     file_logical_bytes, file_allocated_bytes, files, subdirectories, modified_unix_s, \
     modified_subsec_ns, category, partial, inode, sums";

fn stored(value: u64, column: &'static str) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| StoreError::InvalidRow {
        table: TABLE,
        column,
    })
}

fn loaded(value: i64, column: &'static str) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| StoreError::InvalidRow {
        table: TABLE,
        column,
    })
}

type RawRow = (
    i64,
    Option<i64>,
    Vec<u8>,
    [i64; 7],
    Option<(i64, i64)>,
    Option<String>,
    i64,
    Option<i64>,
    Option<String>,
);

fn raw_row(row: &Row<'_>) -> rusqlite::Result<RawRow> {
    let modified: Option<(i64, i64)> = match (row.get(10)?, row.get(11)?) {
        (Some(seconds), Some(nanoseconds)) => Some((seconds, nanoseconds)),
        _ => None,
    };
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        [
            row.get(3)?,
            row.get(4)?,
            row.get(5)?,
            row.get(6)?,
            row.get(7)?,
            row.get(8)?,
            row.get(9)?,
        ],
        modified,
        row.get(12)?,
        row.get(13)?,
        row.get(14)?,
        row.get(15)?,
    ))
}

fn decode(raw: RawRow) -> Result<DirectoryRow, StoreError> {
    let (position, parent, name, numbers, modified, category, partial, inode, sums) = raw;
    let position_of = |value: i64, column: &'static str| {
        u32::try_from(value).map_err(|_| StoreError::InvalidRow {
            table: TABLE,
            column,
        })
    };
    Ok(DirectoryRow {
        position: position_of(position, "position")?,
        parent: parent
            .map(|parent| position_of(parent, "parent"))
            .transpose()?,
        name,
        logical_bytes: Bytes::new(loaded(numbers[0], "logical_bytes")?),
        allocated_bytes: Bytes::new(loaded(numbers[1], "allocated_bytes")?),
        entries: EntryCount::new(loaded(numbers[2], "entries")?),
        file_logical_bytes: Bytes::new(loaded(numbers[3], "file_logical_bytes")?),
        file_allocated_bytes: Bytes::new(loaded(numbers[4], "file_allocated_bytes")?),
        files: EntryCount::new(loaded(numbers[5], "files")?),
        subdirectories: EntryCount::new(loaded(numbers[6], "subdirectories")?),
        modified: modified
            .map(|(seconds, nanoseconds)| wall_from_parts(seconds, nanoseconds, TABLE, "modified"))
            .transpose()?,
        category,
        partial: partial != 0,
        inode: inode.map(|inode| loaded(inode, "inode")).transpose()?,
        sums,
    })
}

impl Store {
    /// Saves one scan record and the rows of its directory index in one
    /// transaction.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Store::insert_scan`], and
    /// [`StoreError::InvalidIndex`] when the rows are more than
    /// [`MAX_INDEX_ROWS`], when a position is not the position of the row in
    /// the list, or when a parent is not a row before it. Nothing is
    /// written on an error.
    pub fn insert_scan_with_index(
        &mut self,
        record: &ScanRecord,
        rows: &[DirectoryRow],
    ) -> Result<(), StoreError> {
        self.save_indexed(record, rows, 0)
    }

    pub(crate) fn save_indexed(
        &mut self,
        record: &ScanRecord,
        rows: &[DirectoryRow],
        reclaim_limit: u32,
    ) -> Result<(), StoreError> {
        check_rows(rows)?;
        if record.result_json.len() > MAX_SCAN_RESULT_BYTES {
            return Err(StoreError::ScanResultTooLarge {
                size: record.result_json.len(),
                limit: MAX_SCAN_RESULT_BYTES,
            });
        }
        let mut reclaim = 0;
        loop {
            let transaction = self
                .connection
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            let mut more = reclaim < reclaim_limit;
            if reclaim > 0 {
                let deleted =
                    super::retention::discard_superseded(&transaction, Some(record), reclaim)?;
                more &= u32::try_from(deleted) == Ok(reclaim);
            }
            match Self::write_indexed(transaction, record, rows, self.page_limit) {
                Err(StoreError::Full(_) | StoreError::HistoryReserve) if more => {
                    reclaim = reclaim.saturating_mul(2).max(1).min(reclaim_limit);
                }
                result => return result,
            }
        }
    }

    fn write_indexed(
        transaction: rusqlite::Transaction<'_>,
        record: &ScanRecord,
        rows: &[DirectoryRow],
        page_limit: Option<u64>,
    ) -> Result<(), StoreError> {
        super::scan::insert_record(&transaction, record)?;
        {
            let mut insert = transaction.prepare_cached(
                "INSERT INTO scan_directory (scan_id, position, parent, name, logical_bytes, \
                 allocated_bytes, entries, file_logical_bytes, file_allocated_bytes, files, \
                 subdirectories, modified_unix_s, modified_subsec_ns, category, partial, inode, \
                 sums) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            )?;
            for row in rows {
                let modified: Option<(i64, i64)> = row.modified.map(wall_parts);
                insert.execute(params![
                    record.scan_id.as_str(),
                    i64::from(row.position),
                    row.parent.map(i64::from),
                    row.name,
                    stored(row.logical_bytes.get(), "logical_bytes")?,
                    stored(row.allocated_bytes.get(), "allocated_bytes")?,
                    stored(row.entries.get(), "entries")?,
                    stored(row.file_logical_bytes.get(), "file_logical_bytes")?,
                    stored(row.file_allocated_bytes.get(), "file_allocated_bytes")?,
                    stored(row.files.get(), "files")?,
                    stored(row.subdirectories.get(), "subdirectories")?,
                    modified.map(|parts| parts.0),
                    modified.map(|parts| parts.1),
                    row.category,
                    i64::from(row.partial),
                    row.inode.map(|inode| stored(inode, "inode")).transpose()?,
                    row.sums,
                ])?;
            }
        }
        if let Some(limit) = page_limit {
            let pages: u32 =
                transaction.pragma_query_value(None, "page_count", |row| row.get(0))?;
            let free: u32 =
                transaction.pragma_query_value(None, "freelist_count", |row| row.get(0))?;
            if limit.saturating_sub(u64::from(pages.saturating_sub(free))) < 4
                && !transaction.query_row(
                    "SELECT EXISTS(SELECT 1 FROM metric_sample LIMIT 1 OFFSET 63)",
                    [],
                    |row| row.get::<_, bool>(0),
                )?
            {
                return Err(StoreError::HistoryReserve);
            }
        }
        transaction.commit()?;
        Ok(())
    }

    /// Reads one directory of the index of a saved scan. Returns `None` when
    /// the index has no row at `position`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidRow`] for a stored value outside its
    /// range, or a storage error.
    pub fn scan_directory(
        &self,
        scan_id: &ScanId,
        position: u32,
    ) -> Result<Option<DirectoryRow>, StoreError> {
        let raw: Option<RawRow> = self
            .connection
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM scan_directory WHERE scan_id = ?1 AND position = ?2"
                ),
                params![scan_id.as_str(), i64::from(position)],
                raw_row,
            )
            .optional()?;
        raw.map(decode).transpose()
    }

    /// Reads the directories of the index whose parent is at `parent`, in
    /// the order of the allocated size from the largest, up to `limit`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidRow`] for a stored value outside its
    /// range, or a storage error.
    pub fn scan_directory_children(
        &self,
        scan_id: &ScanId,
        parent: u32,
        limit: QueryLimit,
    ) -> Result<Vec<DirectoryRow>, StoreError> {
        let mut statement = self.connection.prepare_cached(&format!(
            "SELECT {COLUMNS} FROM scan_directory WHERE scan_id = ?1 AND parent = ?2 \
             ORDER BY allocated_bytes DESC, name LIMIT ?3"
        ))?;
        let raw: Vec<RawRow> = statement
            .query_map(
                params![scan_id.as_str(), i64::from(parent), i64::from(limit.get())],
                raw_row,
            )?
            .collect::<rusqlite::Result<Vec<RawRow>>>()?;
        raw.into_iter().map(decode).collect()
    }

    /// Reads each row of the index of a saved scan, in the order of the
    /// positions, at most [`MAX_INDEX_ROWS`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidRow`] for a stored value outside its
    /// range, or a storage error.
    pub fn scan_directories(&self, scan_id: &ScanId) -> Result<Vec<DirectoryRow>, StoreError> {
        let mut statement = self.connection.prepare_cached(&format!(
            "SELECT {COLUMNS} FROM scan_directory WHERE scan_id = ?1 ORDER BY position LIMIT ?2"
        ))?;
        let raw: Vec<RawRow> = statement
            .query_map(
                params![
                    scan_id.as_str(),
                    i64::try_from(MAX_INDEX_ROWS).unwrap_or(i64::MAX)
                ],
                raw_row,
            )?
            .collect::<rusqlite::Result<Vec<RawRow>>>()?;
        raw.into_iter().map(decode).collect()
    }

    /// The number of rows of the index of a saved scan.
    ///
    /// # Errors
    ///
    /// Returns a storage error.
    pub fn scan_directory_count(&self, scan_id: &ScanId) -> Result<EntryCount, StoreError> {
        let count: i64 = self.connection.query_row(
            "SELECT count(*) FROM scan_directory WHERE scan_id = ?1",
            params![scan_id.as_str()],
            |row| row.get(0),
        )?;
        Ok(EntryCount::new(loaded(count, "count")?))
    }
}

fn check_rows(rows: &[DirectoryRow]) -> Result<(), StoreError> {
    if rows.len() > MAX_INDEX_ROWS {
        return Err(StoreError::InvalidIndex("more rows than the bound"));
    }
    for (index, row) in rows.iter().enumerate() {
        if usize::try_from(row.position).ok() != Some(index) {
            return Err(StoreError::InvalidIndex("a position is not its row"));
        }
        let parent_ok: bool = match row.parent {
            None => row.position == 0,
            Some(parent) => parent < row.position,
        };
        if !parent_ok {
            return Err(StoreError::InvalidIndex("a parent is not a row before it"));
        }
    }
    Ok(())
}
