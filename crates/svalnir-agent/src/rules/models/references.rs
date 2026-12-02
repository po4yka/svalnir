//! The references of a model store: which blobs each manifest of an Ollama
//! store names, and which blobs each revision of a repository of the
//! Hugging Face hub cache links.
//!
//! The functions of this module read names, symbolic link targets, and
//! small manifest files. They follow no symbolic link, enter no other
//! device, and stop at their bounds. A store whose references cannot be
//! read completely gives no set: a blob that an unread manifest names must
//! never look unreferenced.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

/// The largest number of manifests of one Ollama store, and of revisions of
/// one repository of the hub cache, that a reader reads.
pub const MAX_MANIFESTS: usize = 4_096;

/// The largest number of directories below `manifests` of an Ollama store,
/// or below `snapshots` of one repository, that a reader enters.
const MAX_REFERENCE_DIRECTORIES: usize = 20_000;

/// The largest number of entries below `snapshots` of one repository that
/// a reader reads.
const MAX_SNAPSHOT_ENTRIES: usize = 200_000;

/// The largest depth below `manifests` (registry, namespace, model, tag)
/// and below a revision of `snapshots` that a reader enters.
const MAX_REFERENCE_DEPTH: usize = 32;

/// The largest size of an Ollama manifest that a reader reads.
pub const MAX_MANIFEST_BYTES: u64 = 256 * 1024;

/// The prefix of the name of an Ollama blob file.
const OLLAMA_BLOB_PREFIX: &str = "sha256-";

/// Whether `name` is the name of a complete Ollama blob: `sha256-` and 64
/// lowercase hexadecimal digits. A partial download has a suffix and is
/// not such a name.
#[must_use]
pub fn is_ollama_blob_name(name: &str) -> bool {
    name.strip_prefix(OLLAMA_BLOB_PREFIX)
        .is_some_and(|digest| is_lower_hex(digest, 64))
}

/// Whether `name` is the name of a complete blob of the hub cache: the
/// 40 hexadecimal digits of a Git object or the 64 of a SHA-256 digest. A
/// download in progress has the suffix `.incomplete` and is not such a
/// name.
#[must_use]
pub fn is_hub_blob_name(name: &str) -> bool {
    is_lower_hex(name, 40) || is_lower_hex(name, 64)
}

fn is_lower_hex(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// The blob file name of an Ollama digest `sha256:HEX`, or `None` for a
/// digest of another form.
fn ollama_blob_of_digest(digest: &str) -> Option<String> {
    let hex: &str = digest.strip_prefix("sha256:")?;
    let name: String = format!("{OLLAMA_BLOB_PREFIX}{hex}");
    is_ollama_blob_name(&name).then_some(name)
}

/// Why the references of a store are not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReferenceProblem {
    /// A directory could not be read, or an entry changed during the read.
    NotReadable,
    /// A bound of this module stopped the read.
    Bound,
    /// A manifest is not a regular file of at most
    /// [`MAX_MANIFEST_BYTES`], or is not a manifest with valid digests.
    ManifestNotValid,
}

impl ReferenceProblem {
    /// The stable name of the problem.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NotReadable => "references_not_readable",
            Self::Bound => "references_bound_reached",
            Self::ManifestNotValid => "manifest_not_valid",
        }
    }
}

/// One manifest of an Ollama store, or one revision of a repository of
/// the hub cache, with the blob names that it references.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    /// The path of the manifest file or of the revision directory.
    pub path: PathBuf,
    /// The path relative to `manifests` (Ollama) or to `snapshots` (the
    /// hub cache).
    pub relative: PathBuf,
    /// The blob file names, each one time.
    pub blobs: BTreeSet<OsString>,
    /// The regular files of a revision that are not links to a blob: the
    /// hub cache writes them where the filesystem has no symbolic links.
    /// They belong to the revision alone.
    pub own_files: Vec<PathBuf>,
}

/// The directories of `top` to `MAX_REFERENCE_DEPTH`, breadth first, with
/// each regular file and each symbolic link below them given to `visit`
/// with its path relative to `top`. A directory on another device than
/// `top` stops the read.
fn walk(
    top: &Path,
    entries_limit: usize,
    visit: &mut dyn FnMut(&Path, &Path, &std::fs::Metadata) -> Result<(), ReferenceProblem>,
) -> Result<(), ReferenceProblem> {
    // The top must be a directory, not a symbolic link, on the device of
    // the directory that holds it.
    let metadata = std::fs::symlink_metadata(top).map_err(|_| ReferenceProblem::NotReadable)?;
    let parent_device: Option<u64> = top
        .parent()
        .and_then(|parent| std::fs::symlink_metadata(parent).ok())
        .map(|parent| parent.dev());
    if !metadata.is_dir() || parent_device != Some(metadata.dev()) {
        return Err(ReferenceProblem::NotReadable);
    }
    let device: u64 = metadata.dev();
    let mut pending: Vec<(PathBuf, usize)> = vec![(PathBuf::new(), 0)];
    let mut directories: usize = 0;
    let mut entries: usize = 0;
    while let Some((relative, depth)) = pending.pop() {
        directories = directories.saturating_add(1);
        if directories > MAX_REFERENCE_DIRECTORIES {
            return Err(ReferenceProblem::Bound);
        }
        let listing =
            std::fs::read_dir(top.join(&relative)).map_err(|_| ReferenceProblem::NotReadable)?;
        let mut names: Vec<OsString> = Vec::new();
        for entry in listing {
            let entry = entry.map_err(|_| ReferenceProblem::NotReadable)?;
            entries = entries.saturating_add(1);
            if entries > entries_limit {
                return Err(ReferenceProblem::Bound);
            }
            names.push(entry.file_name());
        }
        names.sort();
        for name in names {
            let child: PathBuf = relative.join(&name);
            let path: PathBuf = top.join(&child);
            let metadata =
                std::fs::symlink_metadata(&path).map_err(|_| ReferenceProblem::NotReadable)?;
            if metadata.is_dir() {
                if metadata.dev() != device {
                    return Err(ReferenceProblem::NotReadable);
                }
                if depth.saturating_add(1) >= MAX_REFERENCE_DEPTH {
                    return Err(ReferenceProblem::Bound);
                }
                pending.push((child, depth.saturating_add(1)));
            } else {
                visit(&path, &child, &metadata)?;
            }
        }
    }
    Ok(())
}

/// The manifests of the Ollama store `store` (the directory that holds
/// `manifests` and `blobs`), in path order, each with the blob names that
/// its `config` and its `layers` name.
///
/// A manifest is a regular file below `manifests`, at most
/// [`MAX_MANIFEST_BYTES`], that is JSON with `layers` an array, and whose
/// `config` and each layer has a `digest` of the form `sha256:HEX`. A
/// symbolic link below `manifests` is not followed and is not a manifest.
///
/// # Errors
///
/// Returns a [`ReferenceProblem`] when `manifests` cannot be read
/// completely, when a bound stops the read, or when a file below
/// `manifests` is not a valid manifest.
pub fn ollama_manifests(store: &Path) -> Result<Vec<Reference>, ReferenceProblem> {
    let top: PathBuf = store.join("manifests");
    let mut found: Vec<Reference> = Vec::new();
    walk(
        &top,
        MAX_SNAPSHOT_ENTRIES,
        &mut |path, relative, metadata| {
            if !metadata.is_file() {
                // A symbolic link or another object is not a manifest. It
                // makes the set not known: it can stand for a manifest.
                return Err(ReferenceProblem::ManifestNotValid);
            }
            if found.len() >= MAX_MANIFESTS {
                return Err(ReferenceProblem::Bound);
            }
            let blobs: BTreeSet<OsString> = read_manifest(path, metadata)?;
            found.push(Reference {
                path: path.to_path_buf(),
                relative: relative.to_path_buf(),
                blobs,
                own_files: Vec::new(),
            });
            Ok(())
        },
    )?;
    found.sort_by(|left, right| left.relative.cmp(&right.relative));
    Ok(found)
}

/// The blob names of the manifest at `path`.
fn read_manifest(
    path: &Path,
    metadata: &std::fs::Metadata,
) -> Result<BTreeSet<OsString>, ReferenceProblem> {
    if metadata.len() > MAX_MANIFEST_BYTES {
        return Err(ReferenceProblem::ManifestNotValid);
    }
    let bytes: Vec<u8> = std::fs::read(path).map_err(|_| ReferenceProblem::NotReadable)?;
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| ReferenceProblem::ManifestNotValid)?;
    let mut digests: Vec<&serde_json::Value> = Vec::new();
    if let Some(config) = value.get("config") {
        digests.push(
            config
                .get("digest")
                .ok_or(ReferenceProblem::ManifestNotValid)?,
        );
    }
    let layers = value
        .get("layers")
        .and_then(serde_json::Value::as_array)
        .ok_or(ReferenceProblem::ManifestNotValid)?;
    for layer in layers {
        digests.push(
            layer
                .get("digest")
                .ok_or(ReferenceProblem::ManifestNotValid)?,
        );
    }
    digests
        .into_iter()
        .map(|digest| {
            digest
                .as_str()
                .and_then(ollama_blob_of_digest)
                .map(OsString::from)
                .ok_or(ReferenceProblem::ManifestNotValid)
        })
        .collect()
}

/// The revisions of the repository `repository` of the hub cache (a
/// directory `models--ORG--NAME`, `datasets--...`, or `spaces--...` with
/// `blobs` and `snapshots`), in name order, each with the blob names that
/// its files link.
///
/// Each child directory of `snapshots` is a revision. Below it, a symbolic
/// link whose target ends with `blobs/NAME` names the blob `NAME`; the
/// target is read and never followed. A regular file below a revision is a
/// file of that revision alone. A link to another place makes the set not
/// known.
///
/// # Errors
///
/// Returns a [`ReferenceProblem`] when `snapshots` cannot be read
/// completely, when a bound stops the read, or when a link names no blob.
pub fn hub_revisions(repository: &Path) -> Result<Vec<Reference>, ReferenceProblem> {
    let top: PathBuf = repository.join("snapshots");
    let mut revisions: BTreeMap<PathBuf, Reference> = BTreeMap::new();
    walk(
        &top,
        MAX_SNAPSHOT_ENTRIES,
        &mut |path, relative, metadata| {
            // The first name of the relative path is the revision.
            let Some(std::path::Component::Normal(first)) = relative.components().next() else {
                return Err(ReferenceProblem::NotReadable);
            };
            let revision: PathBuf = PathBuf::from(first);
            if relative == revision {
                // A file directly in `snapshots` is not a revision.
                return Err(ReferenceProblem::ManifestNotValid);
            }
            if !revisions.contains_key(&revision) && revisions.len() >= MAX_MANIFESTS {
                return Err(ReferenceProblem::Bound);
            }
            let entry: &mut Reference =
                revisions
                    .entry(revision.clone())
                    .or_insert_with(|| Reference {
                        path: top.join(&revision),
                        relative: revision.clone(),
                        blobs: BTreeSet::new(),
                        own_files: Vec::new(),
                    });
            if metadata.file_type().is_symlink() {
                let target: PathBuf =
                    std::fs::read_link(path).map_err(|_| ReferenceProblem::NotReadable)?;
                entry.blobs.insert(blob_of_link(&target)?);
            } else if metadata.is_file() {
                entry.own_files.push(path.to_path_buf());
            } else {
                return Err(ReferenceProblem::ManifestNotValid);
            }
            Ok(())
        },
    )?;
    Ok(revisions.into_values().collect())
}

/// The blob name that the link target `target` names: a relative target
/// whose components are `..` and then `blobs` and one blob name.
fn blob_of_link(target: &Path) -> Result<OsString, ReferenceProblem> {
    use std::path::Component;
    let components: Vec<Component<'_>> = target.components().collect();
    let (name, rest) = components
        .split_last()
        .ok_or(ReferenceProblem::ManifestNotValid)?;
    let (blobs, parents) = rest
        .split_last()
        .ok_or(ReferenceProblem::ManifestNotValid)?;
    let plain: bool = *blobs == Component::Normal("blobs".as_ref())
        && !parents.is_empty()
        && parents
            .iter()
            .all(|component| *component == Component::ParentDir);
    let Component::Normal(name) = name else {
        return Err(ReferenceProblem::ManifestNotValid);
    };
    if !plain || !name.to_str().is_some_and(is_hub_blob_name) {
        return Err(ReferenceProblem::ManifestNotValid);
    }
    Ok(name.to_os_string())
}

/// The blob names that a reference of the store of the blob directory
/// `blobs` names: of each manifest of an Ollama store (a directory
/// `manifests` beside `blobs`), or of each revision of a repository of the
/// hub cache (a directory `snapshots` beside `blobs`).
///
/// # Errors
///
/// Returns a [`ReferenceProblem`] when the references cannot be read
/// completely, and [`ReferenceProblem::NotReadable`] when `blobs` has
/// neither `manifests` nor `snapshots` beside it.
pub fn referenced_blobs(blobs: &Path) -> Result<BTreeSet<OsString>, ReferenceProblem> {
    let store: &Path = blobs.parent().ok_or(ReferenceProblem::NotReadable)?;
    let is_directory =
        |name: &str| std::fs::symlink_metadata(store.join(name)).is_ok_and(|meta| meta.is_dir());
    let references: Vec<Reference> = if is_directory("manifests") {
        ollama_manifests(store)?
    } else if is_directory("snapshots") {
        hub_revisions(store)?
    } else {
        return Err(ReferenceProblem::NotReadable);
    };
    Ok(references
        .into_iter()
        .flat_map(|reference| reference.blobs)
        .collect())
}
