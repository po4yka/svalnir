//! The report of the large generated directories that no layout explains
//! (`docs/CLEANUP_RULES.md` section 12, "Unexplained directories").
//!
//! The report is the review input for new layouts. It is read-only: it
//! walks the search roots to find the work trees of Git repositories, asks
//! Git for the ignored directories of each work tree with the read-only
//! query of the rule (the verified executable and the fixed environment),
//! and measures each ignored directory that no unit of the inspection is or
//! holds. It gives no candidate and no authority, and it changes no file.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::Serialize;
use svalnir_core::process::Uid;
use svalnir_core::quantity::Bytes;

use super::inspect::ProjectInspection;
use super::layouts::PROJECT_LAYOUTS;
use crate::platform::volume::MountTable;
use crate::rules::git::{GitOutput, GitTool, GitToolProblem, Repository, RepositoryLookup};
use crate::scan::CancellationToken;

/// The default smallest size of a reported directory: 200 MiB.
pub const DEFAULT_MIN_SIZE: Bytes = Bytes::new(200 * 1024 * 1024);

/// The deepest directory below a search root that the walk for work trees
/// enters.
const MAX_WALK_DEPTH: usize = 6;

/// The largest number of directories that the walk for work trees reads.
const MAX_WALK_DIRECTORIES: usize = 50_000;

/// The largest number of work trees that the report examines.
const MAX_REPOSITORIES: usize = 256;

/// The largest output of one Git query, in bytes.
const MAX_LISTING_BYTES: usize = 1024 * 1024;

/// The largest number of objects that one measurement reads.
const MAX_MEASURED_OBJECTS: u64 = 500_000;

/// The longest time of the whole report.
const MAX_DURATION: Duration = Duration::from_secs(120);

/// The largest number of directories in the report.
pub const MAX_REPORTED_DIRECTORIES: usize = 256;

/// The largest number of entries of a project directory that the marker
/// check reads.
const MAX_MARKER_ENTRIES: usize = 4096;

/// One ignored directory that no layout explains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnexplainedDirectory {
    /// The path of the directory.
    pub path: PathBuf,
    /// The top directory of the work tree of its repository.
    pub work_tree: PathBuf,
    /// The allocated size of the directory and of each object below it.
    /// A lower bound when `complete` is false.
    pub allocated_bytes: Bytes,
    /// Whether the measurement read each object.
    pub complete: bool,
    /// The project markers of the layout catalog in the directory that
    /// holds this directory, by name.
    pub markers: Vec<String>,
}

/// A work tree whose ignored directories could not be listed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RepositoryFailure {
    /// The top directory of the work tree.
    pub work_tree: PathBuf,
    /// The stable reason.
    pub reason: &'static str,
}

/// The report of the unexplained directories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnexplainedReport {
    /// The smallest reported size.
    pub min_size: Bytes,
    /// The number of work trees that the report examined.
    pub repositories: usize,
    /// False when a bound, the deadline, or a cancellation stopped the
    /// walk, a listing, or a measurement: the report is then not complete.
    pub complete: bool,
    /// The directories, the largest first, to [`MAX_REPORTED_DIRECTORIES`].
    pub directories: Vec<UnexplainedDirectory>,
    /// The number of directories that are not in `directories`.
    pub directories_omitted: usize,
    /// The work trees whose listing failed.
    pub failures: Vec<RepositoryFailure>,
}

/// The inputs of the report.
#[derive(Debug, Clone, Copy)]
pub struct UnexplainedRequest<'a> {
    /// The inspection of the search roots, whose units each layout claims.
    pub inspection: &'a ProjectInspection,
    /// The Git executable, or why none was accepted.
    pub git: Result<&'a GitTool, GitToolProblem>,
    /// The user.
    pub principal: Uid,
    /// The smallest reported size.
    pub min_size: Bytes,
}

/// Whether the name `name` matches the marker pattern `pattern`, with `*`
/// for any text and `?` for one byte.
fn matches(pattern: &[u8], name: &[u8]) -> bool {
    match (pattern.split_first(), name.split_first()) {
        (None, None) => true,
        (Some((b'*', rest)), _) => {
            matches(rest, name)
                || name
                    .split_first()
                    .is_some_and(|(_, tail)| matches(pattern, tail))
        }
        (Some((b'?', rest)), Some((_, tail))) => matches(rest, tail),
        (Some((expected, rest)), Some((byte, tail))) => expected == byte && matches(rest, tail),
        _ => false,
    }
}

/// The names of the project markers of the layout catalog that are in
/// `directory`.
pub(super) fn markers_in(directory: &Path) -> Vec<String> {
    let mut names: BTreeSet<String> = BTreeSet::new();
    let entries: Vec<Vec<u8>> = std::fs::read_dir(directory).map_or_else(
        |_| Vec::new(),
        |read| {
            read.flatten()
                .take(MAX_MARKER_ENTRIES)
                .map(|entry| entry.file_name().as_bytes().to_vec())
                .collect()
        },
    );
    for marker in PROJECT_LAYOUTS
        .iter()
        .flat_map(|layout| layout.project_markers)
    {
        let found: bool = if marker.name.contains('/') {
            std::fs::symlink_metadata(directory.join(marker.name)).is_ok()
        } else {
            entries
                .iter()
                .any(|entry| matches(marker.name.as_bytes(), entry))
        };
        if found {
            names.insert(marker.name.to_owned());
        }
    }
    names.into_iter().collect()
}

/// The bounds of one report.
struct Bounds<'a> {
    deadline: Instant,
    cancel: &'a CancellationToken,
    complete: bool,
}

impl Bounds<'_> {
    /// Whether the report must stop now. A stop makes it not complete.
    fn stop(&mut self) -> bool {
        if self.cancel.is_cancelled() || Instant::now() >= self.deadline {
            self.complete = false;
        }
        !self.complete && (self.cancel.is_cancelled() || Instant::now() >= self.deadline)
    }
}

/// The work trees below `root`, to the bounds of the walk. The walk does
/// not follow a symbolic link and does not enter a work tree that it found.
fn work_trees(
    root: &Path,
    principal: Uid,
    mounts: &MountTable,
    bounds: &mut Bounds<'_>,
    found: &mut Vec<Repository>,
) {
    let mut pending: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut read: usize = 0;
    while let Some((directory, depth)) = pending.pop() {
        if bounds.stop() || found.len() >= MAX_REPOSITORIES || read >= MAX_WALK_DIRECTORIES {
            bounds.complete = false;
            return;
        }
        read += 1;
        if std::fs::symlink_metadata(directory.join(".git")).is_ok() {
            if let RepositoryLookup::Found(repository) =
                super::super::git::find_repository(&directory, &directory, principal, mounts)
            {
                found.push(repository);
            }
            continue;
        }
        if depth >= MAX_WALK_DEPTH {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() && !kind.is_symlink() {
                pending.push((entry.path(), depth + 1));
            }
        }
    }
}

/// The ignored directories of `repository`, relative to its work tree, or
/// the reason that they are not known.
fn ignored_directories(
    git: &GitTool,
    repository: &Repository,
) -> Result<(Vec<PathBuf>, bool), &'static str> {
    let output: GitOutput = git
        .run(
            &repository.git_dir,
            Some(&repository.work_tree),
            &[
                OsStr::new("ls-files"),
                OsStr::new("-z"),
                OsStr::new("--others"),
                OsStr::new("--ignored"),
                OsStr::new("--exclude-standard"),
                OsStr::new("--directory"),
                OsStr::new("--no-empty-directory"),
            ],
            MAX_LISTING_BYTES,
        )
        .map_err(crate::rules::git::GitFailure::as_str)?;
    if output.code != 0 {
        return Err("git_query_failed");
    }
    let mut directories: Vec<PathBuf> = Vec::new();
    for name in output.stdout.split(|byte| *byte == 0) {
        // A directory ends with `/`. A truncated last name has no end.
        if let Some(directory) = name.strip_suffix(b"/")
            && !directory.is_empty()
        {
            directories.push(PathBuf::from(OsStr::from_bytes(directory)));
        }
    }
    Ok((directories, !output.truncated))
}

/// The allocated size of `path` and of each object below it, and whether
/// the measurement read each object. It does not follow a symbolic link.
fn measure(path: &Path, bounds: &mut Bounds<'_>) -> (Bytes, bool) {
    let mut total: u64 = 0;
    let mut objects: u64 = 0;
    let mut complete: bool = true;
    let mut pending: Vec<PathBuf> = vec![path.to_path_buf()];
    while let Some(current) = pending.pop() {
        if objects >= MAX_MEASURED_OBJECTS || bounds.stop() {
            complete = false;
            break;
        }
        objects += 1;
        let Ok(metadata) = std::fs::symlink_metadata(&current) else {
            complete = false;
            continue;
        };
        total = total.saturating_add(metadata.blocks().saturating_mul(512));
        if metadata.is_dir() {
            match std::fs::read_dir(&current) {
                Ok(entries) => pending.extend(entries.flatten().map(|entry| entry.path())),
                Err(_) => complete = false,
            }
        }
    }
    (Bytes::new(total), complete)
}

/// Whether a unit of the inspection is `directory` or holds it, or is
/// inside it: a layout explains the directory or a part of it.
fn is_claimed(directory: &Path, units: &[PathBuf]) -> bool {
    units
        .iter()
        .any(|unit| directory.starts_with(unit) || unit.starts_with(directory))
}

/// The report of the ignored directories of the search roots of
/// `request.inspection` that no unit is, holds, or is in, and that are at
/// least `request.min_size`.
#[must_use]
pub fn unexplained(
    request: &UnexplainedRequest<'_>,
    cancel: &CancellationToken,
) -> UnexplainedReport {
    let mut bounds = Bounds {
        deadline: Instant::now() + MAX_DURATION,
        cancel,
        complete: true,
    };
    let mut report = UnexplainedReport {
        min_size: request.min_size,
        repositories: 0,
        complete: true,
        directories: Vec::new(),
        directories_omitted: 0,
        failures: Vec::new(),
    };
    let Ok(git) = request.git else {
        report.complete = false;
        return report;
    };
    let Ok(mounts) = MountTable::read() else {
        report.complete = false;
        return report;
    };
    let units: Vec<PathBuf> = request
        .inspection
        .units
        .iter()
        .map(|unit| unit.path.clone())
        .collect();
    let mut repositories: Vec<Repository> = Vec::new();
    for root in &request.inspection.roots {
        if let (Some(path), super::SearchRootOutcome::Examined(_)) = (&root.path, &root.outcome) {
            work_trees(
                path,
                request.principal,
                &mounts,
                &mut bounds,
                &mut repositories,
            );
        }
    }
    report.repositories = repositories.len();
    let mut found: Vec<UnexplainedDirectory> = Vec::new();
    for repository in &repositories {
        if bounds.stop() {
            break;
        }
        let (relative, listed) = match ignored_directories(git, repository) {
            Ok(listing) => listing,
            Err(reason) => {
                report.failures.push(RepositoryFailure {
                    work_tree: repository.work_tree.clone(),
                    reason,
                });
                continue;
            }
        };
        if !listed {
            bounds.complete = false;
            report.failures.push(RepositoryFailure {
                work_tree: repository.work_tree.clone(),
                reason: "git_output_truncated",
            });
        }
        for name in relative {
            let path: PathBuf = repository.work_tree.join(&name);
            if is_claimed(&path, &units) {
                continue;
            }
            match std::fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.is_dir() => {}
                _ => continue,
            }
            let (allocated_bytes, complete) = measure(&path, &mut bounds);
            if !complete {
                bounds.complete = false;
            }
            if allocated_bytes < request.min_size {
                continue;
            }
            let markers: Vec<String> = path.parent().map_or_else(Vec::new, markers_in);
            found.push(UnexplainedDirectory {
                path,
                work_tree: repository.work_tree.clone(),
                allocated_bytes,
                complete,
                markers,
            });
        }
    }
    found.sort_by(|left, right| {
        right
            .allocated_bytes
            .cmp(&left.allocated_bytes)
            .then_with(|| left.path.cmp(&right.path))
    });
    report.directories_omitted = found.len().saturating_sub(MAX_REPORTED_DIRECTORIES);
    found.truncate(MAX_REPORTED_DIRECTORIES);
    report.directories = found;
    report.complete = bounds.complete;
    report
}

#[cfg(test)]
mod tests {
    use super::matches;

    #[test]
    fn a_marker_pattern_matches_a_name() {
        assert!(matches(b"*.csproj", b"App.csproj"));
        assert!(matches(b"*.xcodeproj", b"A.xcodeproj"));
        assert!(matches(b"package.json", b"package.json"));
        assert!(matches(b"a?c", b"abc"));
        assert!(!matches(b"*.csproj", b"App.fsproj"));
        assert!(!matches(b"a?c", b"ac"));
        assert!(!matches(b"package.json", b"package.jsonx"));
    }
}
