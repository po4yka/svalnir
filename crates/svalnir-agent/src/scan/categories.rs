//! The storage categories of a scan (`docs/RESOURCE_MODEL.md` section 8,
//! "Storage categories").
//!
//! The traversal places each directory with the classifier of
//! `svalnir_core::storage` and adds each counted object to one category:
//! the two byte measures for the first name of an object, and the entry
//! measure for each name. The result has the totals of each category, in
//! the order of the list, and a bounded list of the recognized locations.
//!
//! A category is an attribution for a person. It is not a policy input, it
//! is not a root of a cleanup rule, and it never permits a removal.

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use svalnir_core::config::glob_matches;
use svalnir_core::quantity::{Bytes, EntryCount};
use svalnir_core::storage::{
    CATEGORY_COUNT, CATEGORY_LIST_VERSION, Marker, MarkerKind, MarkerProbe, StorageCategory,
};

use super::model::{
    CategoryBreakdown, CategoryTotal, CategoryUnavailable, EntryKind, RecognizedLocation,
};
use super::native::{self, DirStream, RawMetadata};

/// The largest number of names that one marker pattern reads in one
/// directory. A pattern that no name of the first names matches is absent.
pub(super) const MAX_MARKER_NAMES: usize = 4_096;

/// The sums of one category during a scan.
#[derive(Debug, Clone, Copy, Default)]
struct Sums {
    logical: Bytes,
    allocated: Bytes,
    entries: EntryCount,
}

/// The category sums of a scan.
#[derive(Debug, Clone, Default)]
pub(super) struct CategoryTally {
    sums: [Sums; CATEGORY_COUNT],
    overflow: bool,
}

impl CategoryTally {
    /// Adds the sizes and the names of one counted object to `category`.
    pub(super) fn add(
        &mut self,
        category: StorageCategory,
        logical: Bytes,
        allocated: Bytes,
        entries: EntryCount,
    ) {
        let Some(sums) = self.sums.get_mut(category.index()) else {
            self.overflow = true;
            return;
        };
        match (
            sums.logical.checked_add(logical),
            sums.allocated.checked_add(allocated),
            sums.entries.checked_add(entries),
        ) {
            (Some(logical), Some(allocated), Some(entries)) => {
                *sums = Sums {
                    logical,
                    allocated,
                    entries,
                };
            }
            _ => self.overflow = true,
        }
    }

    pub(super) fn totals(&self) -> Option<Vec<CategoryTotal>> {
        (!self.overflow).then(|| {
            StorageCategory::ALL
                .iter()
                .zip(&self.sums)
                .map(|(category, sums)| CategoryTotal {
                    category: *category,
                    logical_bytes: sums.logical,
                    allocated_bytes: sums.allocated,
                    entries: sums.entries,
                })
                .collect()
        })
    }

    /// The breakdown. It is unavailable when a sum overflowed or when the
    /// sums of a measure are not the total of the scan.
    pub(super) fn finish(
        self,
        logical: Bytes,
        allocated: Bytes,
        entries: EntryCount,
        locations: Vec<RecognizedLocation>,
        locations_omitted: EntryCount,
    ) -> CategoryBreakdown {
        let inconsistent = CategoryBreakdown::Unavailable {
            cause: CategoryUnavailable::Inconsistent,
        };
        if self.overflow {
            return inconsistent;
        }
        let mut sum = Sums::default();
        for sums in &self.sums {
            match (
                sum.logical.checked_add(sums.logical),
                sum.allocated.checked_add(sums.allocated),
                sum.entries.checked_add(sums.entries),
            ) {
                (Some(logical), Some(allocated), Some(entries)) => {
                    sum = Sums {
                        logical,
                        allocated,
                        entries,
                    };
                }
                _ => return inconsistent,
            }
        }
        if sum.logical != logical || sum.allocated != allocated || sum.entries != entries {
            return inconsistent;
        }
        CategoryBreakdown::Available {
            list_version: CATEGORY_LIST_VERSION,
            totals: StorageCategory::ALL
                .iter()
                .zip(self.sums)
                .map(|(category, sums)| CategoryTotal {
                    category: *category,
                    logical_bytes: sums.logical,
                    allocated_bytes: sums.allocated,
                    entries: sums.entries,
                })
                .collect(),
            locations,
            locations_omitted,
        }
    }
}

fn is_pattern(name: &[u8]) -> bool {
    name.iter().any(|byte| matches!(byte, b'*' | b'?'))
}

fn kind_matches(metadata: &RawMetadata, kind: MarkerKind) -> bool {
    matches!(
        (metadata.kind, kind),
        (EntryKind::File, MarkerKind::File) | (EntryKind::Directory, MarkerKind::Directory)
    )
}

fn c_name(name: &[u8]) -> Option<std::ffi::CString> {
    std::ffi::CString::new(name).ok()
}

/// Whether the open directory `directory` has an entry that matches
/// `marker`. The call reads metadata and names only, relative to the open
/// directory, and follows no symbolic link: a symbolic link is never a
/// marker. A failed call is an absent marker.
pub(super) fn marker_present(directory: BorrowedFd<'_>, marker: &Marker) -> bool {
    let name: &[u8] = marker.name.as_bytes();
    if name.contains(&b'/') {
        return path_marker_present(directory, name, marker.kind);
    }
    if is_pattern(name) {
        return pattern_marker_present(directory, name, marker.kind);
    }
    c_name(name)
        .and_then(|name| native::stat_child(directory, &name).ok())
        .is_some_and(|metadata| kind_matches(&metadata, marker.kind))
}

/// A marker that is a path of names: each name before the last must be a
/// directory, which is opened with no-follow protection.
fn path_marker_present(directory: BorrowedFd<'_>, path: &[u8], kind: MarkerKind) -> bool {
    let names: Vec<&[u8]> = path
        .split(|byte| *byte == b'/')
        .filter(|name| !name.is_empty())
        .collect();
    let Some((last, parents)) = names.split_last() else {
        return false;
    };
    let mut opened: Option<OwnedFd> = None;
    for name in parents {
        let Some(name) = c_name(name) else {
            return false;
        };
        let current: BorrowedFd<'_> = match &opened {
            Some(descriptor) => descriptor.as_fd(),
            None => directory,
        };
        match native::open_child(current, &name) {
            Ok(next) => opened = Some(next),
            Err(_) => return false,
        }
    }
    let current: BorrowedFd<'_> = match &opened {
        Some(descriptor) => descriptor.as_fd(),
        None => directory,
    };
    c_name(last)
        .and_then(|name| native::stat_child(current, &name).ok())
        .is_some_and(|metadata| kind_matches(&metadata, kind))
}

/// A marker that is a pattern: the call reads the names of the directory
/// through a new descriptor, so the listing of the scan is not changed.
fn pattern_marker_present(directory: BorrowedFd<'_>, pattern: &[u8], kind: MarkerKind) -> bool {
    let listed: io::Result<DirStream> =
        native::open_child(directory, c".").and_then(DirStream::from_descriptor);
    let Ok(mut stream) = listed else {
        return false;
    };
    let mut name: Vec<u8> = Vec::new();
    for _ in 0..MAX_MARKER_NAMES {
        match stream.next_name(&mut name) {
            Ok(true) => {}
            Ok(false) | Err(_) => return false,
        }
        let bare: &[u8] = name.strip_suffix(&[0]).unwrap_or(&name);
        if bare == b"." || bare == b".." || !glob_matches(pattern, bare, false) {
            continue;
        }
        let Ok(c_text) = CStr::from_bytes_with_nul(&name) else {
            continue;
        };
        if native::stat_child(stream.descriptor(), c_text)
            .is_ok_and(|metadata| kind_matches(&metadata, kind))
        {
            return true;
        }
    }
    false
}

/// The directories that a marker question can name: level 0 is the
/// candidate directory, and each higher level is the directory above.
pub(super) trait Ancestry {
    /// Calls `check` with the open directory of `level`, and returns its
    /// answer. Returns `false` when the directory is not open and cannot be
    /// opened.
    fn with_level(&mut self, level: usize, check: &mut dyn FnMut(BorrowedFd<'_>) -> bool) -> bool;
}

/// A [`MarkerProbe`] over an [`Ancestry`].
pub(super) struct AncestryProbe<'a>(pub(super) &'a mut dyn Ancestry);

impl MarkerProbe for AncestryProbe<'_> {
    fn has_marker(&mut self, levels_up: usize, marker: &Marker) -> bool {
        self.0.with_level(levels_up, &mut |directory| {
            marker_present(directory, marker)
        })
    }
}

/// The directories above an open root, opened on request with `..`
/// relative to the directory below, and kept for the scan.
#[derive(Debug, Default)]
pub(super) struct AboveRoot {
    /// Index 0 is the parent of the root.
    opened: Vec<OwnedFd>,
    /// Whether an open failed; no higher level is tried again.
    failed: bool,
}

/// The largest number of directories above the root that a probe opens:
/// a layout has at most three names.
const MAX_LEVELS_ABOVE_ROOT: usize = 3;

impl AboveRoot {
    /// The directory `distance` levels above `root` (1 is the parent).
    pub(super) fn level<'a>(
        &'a mut self,
        root: BorrowedFd<'a>,
        distance: usize,
    ) -> Option<BorrowedFd<'a>> {
        if distance == 0 || distance > MAX_LEVELS_ABOVE_ROOT {
            return None;
        }
        while self.opened.len() < distance && !self.failed {
            let below: BorrowedFd<'_> = match self.opened.last() {
                Some(descriptor) => descriptor.as_fd(),
                None => root,
            };
            match native::open_child(below, c"..") {
                Ok(descriptor) => self.opened.push(descriptor),
                Err(_) => self.failed = true,
            }
        }
        self.opened.get(distance - 1).map(AsFd::as_fd)
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::os::fd::AsFd as _;

    use svalnir_core::quantity::{Bytes, EntryCount};
    use svalnir_core::storage::{Marker, MarkerKind, StorageCategory};

    use super::{CategoryTally, marker_present};
    use crate::scan::model::{CategoryBreakdown, CategoryUnavailable};

    fn marker(name: &'static str, kind: MarkerKind) -> Marker {
        Marker {
            name: Cow::Borrowed(name),
            kind,
        }
    }

    #[test]
    fn the_breakdown_is_unavailable_when_a_sum_is_not_the_total() {
        let mut tally = CategoryTally::default();
        tally.add(
            StorageCategory::Caches,
            Bytes::new(10),
            Bytes::new(16),
            EntryCount::new(2),
        );
        tally.add(
            StorageCategory::Other,
            Bytes::new(5),
            Bytes::new(8),
            EntryCount::new(1),
        );
        let good = tally.clone().finish(
            Bytes::new(15),
            Bytes::new(24),
            EntryCount::new(3),
            Vec::new(),
            EntryCount::ZERO,
        );
        let totals = good.totals().unwrap();
        assert_eq!(totals.len(), 12);
        assert_eq!(
            totals[StorageCategory::Caches.index()].entries,
            EntryCount::new(2)
        );
        let bad = tally.finish(
            Bytes::new(15),
            Bytes::new(25),
            EntryCount::new(3),
            Vec::new(),
            EntryCount::ZERO,
        );
        assert_eq!(
            bad,
            CategoryBreakdown::Unavailable {
                cause: CategoryUnavailable::Inconsistent
            }
        );
    }

    #[test]
    fn a_marker_is_a_name_a_pattern_or_a_path_and_never_a_link() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("Cargo.toml"), b"").unwrap();
        std::fs::write(directory.path().join("app.csproj"), b"").unwrap();
        std::fs::create_dir_all(directory.path().join("ProjectSettings")).unwrap();
        std::fs::write(
            directory.path().join("ProjectSettings/ProjectVersion.txt"),
            b"",
        )
        .unwrap();
        std::os::unix::fs::symlink("Cargo.toml", directory.path().join("package.json")).unwrap();
        std::fs::create_dir(directory.path().join(".storybook")).unwrap();
        let open = std::fs::File::open(directory.path()).unwrap();
        let fd = open.as_fd();
        assert!(marker_present(fd, &marker("Cargo.toml", MarkerKind::File)));
        assert!(!marker_present(
            fd,
            &marker("Cargo.toml", MarkerKind::Directory)
        ));
        assert!(marker_present(fd, &marker("*.csproj", MarkerKind::File)));
        assert!(!marker_present(fd, &marker("*.fsproj", MarkerKind::File)));
        assert!(marker_present(
            fd,
            &marker("ProjectSettings/ProjectVersion.txt", MarkerKind::File)
        ));
        assert!(!marker_present(
            fd,
            &marker("package.json", MarkerKind::File)
        ));
        assert!(marker_present(
            fd,
            &marker(".storybook", MarkerKind::Directory)
        ));
        assert!(!marker_present(fd, &marker("absent", MarkerKind::File)));
    }
}
