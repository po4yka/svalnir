//! The deterministic fixture tree of the scan benchmark.
//!
//! [`Fixture::generate`] makes a new directory below a parent directory
//! that the caller names (by default the temporary directory of the
//! process), writes a tree into it from a [`FixtureSpec`], and deletes the
//! directory when the [`Fixture`] is dropped. The generator writes and
//! deletes only below the directory that it made: it never opens a path of
//! the parent for a write, and the delete does not follow a symbolic link.
//!
//! The same spec gives the same names, sizes, links, and times on each run.
//! Only the path of the new directory, the inode numbers, and the change
//! times of the objects are different, and the scan digest does not bind
//! them.

use std::fs::{self, File, FileTimes};
use std::io::{self, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::rng::SplitMix64;

/// The file name extensions of the generated files, in a fixed sequence.
/// The set has one or more names of each kind of file of the storage
/// review, and names of no known kind.
pub const EXTENSIONS: [&str; 16] = [
    "txt", "rs", "json", "mp4", "mov", "mp3", "jpg", "png", "pdf", "zip", "tar", "docx", "gguf",
    "vmdk", "dat", "o",
];

/// The modification time of the newest generated file: 2026-01-01T00:00:00Z.
const NEWEST_MODIFICATION_S: u64 = 1_767_225_600;

/// The largest age of a generated file, in days.
const MAX_AGE_DAYS: u64 = 1_000;

/// The size of the write buffer.
const BUFFER_BYTES: usize = 64 * 1024;

/// The number of files in the unreadable folder.
const LOCKED_FILES: u32 = 3;

/// The name of the unreadable folder below the root of the tree.
pub const LOCKED_FOLDER: &str = "locked";

/// The largest file count of one fixture.
pub const MAX_FILES: u32 = 10_000_000;

/// The parameters of one fixture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FixtureSpec {
    /// The seed of the generator.
    pub seed: u64,
    /// The number of regular files, without the links, the clones, and the
    /// files of the unreadable folder.
    pub files: u32,
    /// The number of files in each folder. At least 1.
    pub files_per_folder: u32,
    /// The number of child folders of each folder. At least 2.
    pub fan_out: u32,
    /// The share of files that get a second name (a hard link) in another
    /// folder, in parts of 1,000.
    pub hard_link_per_mille: u16,
    /// The number of symbolic links. Each has a relative target, which can
    /// be absent.
    pub symlinks: u32,
    /// The number of APFS clones. The generator makes none when the volume
    /// refuses the first one.
    pub clones: u32,
    /// Whether the tree has a folder that the user cannot read.
    pub unreadable_folder: bool,
    /// The largest size of one file.
    pub max_file_bytes: u64,
}

impl Default for FixtureSpec {
    fn default() -> Self {
        Self {
            seed: 1,
            files: 10_000,
            files_per_folder: 50,
            fan_out: 8,
            hard_link_per_mille: 20,
            symlinks: 100,
            clones: 50,
            unreadable_folder: true,
            max_file_bytes: 4 * 1024 * 1024,
        }
    }
}

/// What the generator made.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FixtureSummary {
    /// The number of folders, with the root and without the unreadable
    /// folder.
    pub folders: u64,
    /// The number of regular files, without the links and the clones.
    pub files: u64,
    /// The number of second names of files.
    pub hard_links: u64,
    /// The number of symbolic links.
    pub symlinks: u64,
    /// Whether the volume made the first clone. `None` when the spec asks
    /// for no clone or the system has no clone call.
    pub clones_supported: Option<bool>,
    /// The number of clones.
    pub clones: u64,
    /// Whether the tree has the unreadable folder.
    pub unreadable_folder: bool,
    /// The sum of the file sizes that the generator wrote.
    pub bytes_written: u64,
}

/// A fixture tree in a directory that the generator made. Drop deletes the
/// directory.
#[derive(Debug)]
pub struct Fixture {
    /// The directory that the generator made. Drop deletes it.
    base: PathBuf,
    /// The root of the tree, below `base`.
    root: PathBuf,
    /// The unreadable folder, when there is one. Drop makes it readable
    /// again before the delete.
    locked: Option<PathBuf>,
    summary: FixtureSummary,
}

/// The number of fixtures of this process, for a unique directory name.
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

impl FixtureSpec {
    /// Checks the bounds of the spec.
    ///
    /// # Errors
    ///
    /// Returns an `InvalidInput` error for a value outside its bounds.
    pub fn validate(&self) -> io::Result<()> {
        if self.files > MAX_FILES {
            return Err(invalid("the file count is above 10,000,000"));
        }
        if self.files_per_folder == 0 {
            return Err(invalid("the files per folder must be at least 1"));
        }
        if self.fan_out < 2 {
            return Err(invalid("the fan-out must be at least 2"));
        }
        if self.hard_link_per_mille > 1_000 {
            return Err(invalid("the hard-link share is above 1,000 per mille"));
        }
        if self.symlinks > MAX_FILES || self.clones > MAX_FILES {
            return Err(invalid("a link or clone count is above 10,000,000"));
        }
        Ok(())
    }

    /// The number of folders of the tree, with the root.
    fn folder_count(&self) -> u64 {
        u64::from(self.files)
            .div_ceil(u64::from(self.files_per_folder))
            .max(1)
    }
}

/// The relative path of folder `index` below the root. Folder 0 is the root.
/// The parent of folder `i` is folder `(i - 1) / fan_out`.
fn folder_path(index: u64, fan_out: u64) -> PathBuf {
    let mut names: Vec<String> = Vec::new();
    let mut current: u64 = index;
    while current > 0 {
        names.push(format!("d{current:07}"));
        current = (current - 1) / fan_out;
    }
    names.iter().rev().collect()
}

/// The size of a file: most files are small, some are medium, and a few
/// are large.
fn file_size(generator: &mut SplitMix64, max_file_bytes: u64) -> u64 {
    let class: u64 = generator.below(100);
    let bound: u64 = if class < 70 {
        4_096
    } else if class < 95 {
        256 * 1024
    } else {
        max_file_bytes
    };
    generator.below(bound.min(max_file_bytes).saturating_add(1))
}

fn write_file(path: &Path, size: u64, pattern: u8, buffer: &mut [u8]) -> io::Result<()> {
    buffer.fill(pattern);
    let mut file: File = File::create_new(path)?;
    let mut left: u64 = size;
    while left > 0 {
        let chunk: usize = usize::try_from(left.min(BUFFER_BYTES as u64)).unwrap_or(BUFFER_BYTES);
        file.write_all(&buffer[..chunk])?;
        left -= chunk as u64;
    }
    Ok(())
}

/// Sets the modification and the access time of a file from the generator.
fn set_times(path: &Path, generator: &mut SplitMix64) -> io::Result<()> {
    let age_s: u64 = generator.below(MAX_AGE_DAYS * 86_400);
    let access_after_s: u64 = generator.below(age_s.saturating_add(1));
    let modified: SystemTime = UNIX_EPOCH + Duration::from_secs(NEWEST_MODIFICATION_S - age_s);
    let accessed: SystemTime = modified + Duration::from_secs(access_after_s);
    File::options().write(true).open(path)?.set_times(
        FileTimes::new()
            .set_modified(modified)
            .set_accessed(accessed),
    )
}

/// `CLONE_NOFOLLOW` of `<sys/clonefile.h>`. The `libc` crate does not have
/// it.
#[cfg(target_os = "macos")]
const CLONE_NOFOLLOW: u32 = 0x0001;

/// Makes a clone of `source` at `destination` with `clonefile(2)`.
#[cfg(target_os = "macos")]
fn clone_file(source: &Path, destination: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;
    let to_c = |path: &Path| {
        CString::new(path.as_os_str().as_bytes()).map_err(|_| invalid("a path has a NUL byte"))
    };
    let source: CString = to_c(source)?;
    let destination: CString = to_c(destination)?;
    // SAFETY: both arguments are NUL-terminated strings that live for the
    // call, and the call keeps no pointer after it returns. `CLONE_NOFOLLOW`
    // makes the call refuse a symbolic link at the source.
    let status: libc::c_int =
        unsafe { libc::clonefile(source.as_ptr(), destination.as_ptr(), CLONE_NOFOLLOW) };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "macos"))]
fn clone_file(_source: &Path, _destination: &Path) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

impl Fixture {
    /// Makes a new directory below `parent` and writes the tree of `spec`
    /// into it.
    ///
    /// # Errors
    ///
    /// Returns the error of a spec that is not valid, or of the first
    /// filesystem call that failed. The directory that the call made is then
    /// already deleted.
    pub fn generate(spec: &FixtureSpec, parent: &Path) -> io::Result<Self> {
        spec.validate()?;
        let nanoseconds: u128 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let base: PathBuf = parent.join(format!(
            "svalnir-bench-{}-{nanoseconds:x}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        // `create` fails when the name exists, so the fixture never takes a
        // directory that it did not make.
        fs::DirBuilder::new().mode(0o700).create(&base)?;
        let mut fixture = Self {
            root: base.join("tree"),
            base,
            locked: None,
            summary: FixtureSummary::default(),
        };
        // On an error, the drop of `fixture` deletes the directory.
        fixture.fill(spec)?;
        Ok(fixture)
    }

    /// The root of the tree, which a scan reads.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// What the generator made.
    pub fn summary(&self) -> &FixtureSummary {
        &self.summary
    }

    fn fill(&mut self, spec: &FixtureSpec) -> io::Result<()> {
        let mut generator = SplitMix64::new(spec.seed);
        let mut buffer: Vec<u8> = vec![0; BUFFER_BYTES];
        let fan_out: u64 = u64::from(spec.fan_out);
        let folders: u64 = spec.folder_count();
        for index in 0..folders {
            fs::DirBuilder::new()
                .mode(0o755)
                .create(self.root.join(folder_path(index, fan_out)))?;
        }
        self.summary.folders = folders;
        let per_folder: u64 = u64::from(spec.files_per_folder);
        let file_path = |index: u64, generator: &mut SplitMix64| -> PathBuf {
            let extension: &str = EXTENSIONS
                .get(usize::try_from(generator.below(EXTENSIONS.len() as u64)).unwrap_or(0))
                .copied()
                .unwrap_or("dat");
            self.root
                .join(folder_path(index / per_folder, fan_out))
                .join(format!("f{index:07}.{extension}"))
        };
        let mut paths: Vec<PathBuf> = Vec::with_capacity(spec.files as usize);
        for index in 0..u64::from(spec.files) {
            let path: PathBuf = file_path(index, &mut generator);
            let size: u64 = file_size(&mut generator, spec.max_file_bytes);
            write_file(
                &path,
                size,
                u8::try_from(index % 251).unwrap_or(0),
                &mut buffer,
            )?;
            set_times(&path, &mut generator)?;
            self.summary.bytes_written = self.summary.bytes_written.saturating_add(size);
            self.summary.files += 1;
            paths.push(path);
        }
        for (index, path) in (0_u64..).zip(&paths) {
            if generator.below(1_000) < u64::from(spec.hard_link_per_mille) {
                let folder: u64 = (index / per_folder + 1) % folders;
                let link: PathBuf = self
                    .root
                    .join(folder_path(folder, fan_out))
                    .join(format!("h{index:07}.lnk"));
                fs::hard_link(path, link)?;
                self.summary.hard_links += 1;
            }
        }
        for index in 0..u64::from(spec.symlinks) {
            let folder: u64 = index % folders;
            let target: u64 = generator.below(u64::from(spec.files).max(1) * 2);
            let link: PathBuf = self
                .root
                .join(folder_path(folder, fan_out))
                .join(format!("s{index:07}.link"));
            std::os::unix::fs::symlink(format!("f{target:07}.txt"), link)?;
            self.summary.symlinks += 1;
        }
        if spec.clones > 0 && !paths.is_empty() {
            for index in 0..u64::from(spec.clones) {
                let source_index: usize =
                    usize::try_from(generator.below(paths.len() as u64)).unwrap_or(0);
                let Some(source) = paths.get(source_index) else {
                    break;
                };
                let destination: PathBuf = source.with_extension(format!("c{index}.clone"));
                match clone_file(source, &destination) {
                    Ok(()) => {
                        self.summary.clones += 1;
                        self.summary.clones_supported = Some(true);
                    }
                    Err(_) if self.summary.clones == 0 => {
                        // The volume or the system has no clone: the fixture
                        // has none, and the summary says so.
                        self.summary.clones_supported = Some(false);
                        break;
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        if spec.unreadable_folder {
            let locked: PathBuf = self.root.join(LOCKED_FOLDER);
            fs::DirBuilder::new().mode(0o755).create(&locked)?;
            for index in 0..LOCKED_FILES {
                write_file(
                    &locked.join(format!("l{index}.dat")),
                    1_024,
                    0x5a,
                    &mut buffer,
                )?;
            }
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o000))?;
            self.locked = Some(locked);
            self.summary.unreadable_folder = true;
        }
        Ok(())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(locked) = &self.locked {
            // The delete must list the folder. A failure leaves the
            // directory in the temporary directory of the system.
            let _restored: io::Result<()> =
                fs::set_permissions(locked, fs::Permissions::from_mode(0o700));
        }
        // `remove_dir_all` does not follow a symbolic link: it deletes the
        // link, not its target.
        let _removed: io::Result<()> = fs::remove_dir_all(&self.base);
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{Fixture, FixtureSpec, folder_path};

    fn small(seed: u64) -> FixtureSpec {
        FixtureSpec {
            seed,
            files: 120,
            files_per_folder: 10,
            fan_out: 3,
            hard_link_per_mille: 100,
            symlinks: 7,
            clones: 4,
            unreadable_folder: true,
            max_file_bytes: 64 * 1024,
        }
    }

    #[test]
    fn folder_paths_follow_the_fan_out() {
        assert_eq!(folder_path(0, 3), PathBuf::new());
        assert_eq!(folder_path(1, 3), PathBuf::from("d0000001"));
        assert_eq!(folder_path(4, 3), PathBuf::from("d0000001/d0000004"));
        assert_eq!(
            folder_path(13, 3),
            PathBuf::from("d0000001/d0000004/d0000013")
        );
    }

    #[test]
    fn the_spec_bounds_are_checked() {
        let mut spec = small(1);
        spec.files_per_folder = 0;
        assert!(spec.validate().is_err());
        let mut spec = small(1);
        spec.fan_out = 1;
        assert!(spec.validate().is_err());
        let mut spec = small(1);
        spec.hard_link_per_mille = 1_001;
        assert!(spec.validate().is_err());
    }

    #[test]
    fn the_fixture_has_the_requested_parts_and_drop_deletes_it() {
        let parent = tempfile::tempdir().unwrap();
        let spec = small(7);
        let fixture = Fixture::generate(&spec, parent.path()).unwrap();
        let summary = fixture.summary().clone();
        assert_eq!(summary.files, 120);
        assert_eq!(summary.folders, 12);
        assert_eq!(summary.symlinks, 7);
        assert!(summary.hard_links > 0, "{summary:?}");
        assert!(summary.unreadable_folder);
        assert!(fixture.root().join("locked").is_dir());
        let base = fixture.root().parent().unwrap().to_path_buf();
        assert!(base.starts_with(parent.path()));
        drop(fixture);
        assert!(!base.exists());
        assert_eq!(std::fs::read_dir(parent.path()).unwrap().count(), 0);
    }

    #[test]
    fn the_same_seed_gives_the_same_summary() {
        let parent = tempfile::tempdir().unwrap();
        let first = Fixture::generate(&small(11), parent.path()).unwrap();
        let second = Fixture::generate(&small(11), parent.path()).unwrap();
        assert_eq!(first.summary(), second.summary());
        assert_ne!(first.root(), second.root());
    }
}
