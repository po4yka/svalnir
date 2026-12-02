//! The inventory of the local model stores (`docs/CLEANUP_RULES.md`
//! section 12, `models.store-inventory`; backlog task `RULE-17`).
//!
//! A model store keeps content-addressed blobs and the manifests that name
//! them: the manifests of an Ollama store, and the revisions (snapshots) of
//! each repository of the Hugging Face hub cache. Two manifests can name
//! one blob, so the size of a model is not the storage that its removal
//! gives back. The inventory gives one entry for each manifest, with the
//! bytes of the blobs that only that manifest names (`private`) and the
//! bytes of the blobs that it shares with another manifest (`shared`), and
//! the bytes of the blobs that no manifest names.
//!
//! The rule has the inspection mode only: it gives no candidate and
//! removes nothing. A model is large and slow to download again. The blobs
//! that no manifest names are the units of the clear rule
//! `models.unreferenced-blobs` ([`super::clear`]). The inventory runs no
//! tool of a producer (`ollama`, `hf`) and reads no environment variable,
//! so a store that `OLLAMA_MODELS`, `HF_HOME`, or `HF_HUB_CACHE` moves is
//! not seen.

mod references;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use serde::Serialize;
use svalnir_core::action::{Checked, ExecutorRole, FileObjectType, WorkCharge};
use svalnir_core::file::LosslessPath;
use svalnir_core::id::{RuleId, RuleRevisionId};
use svalnir_core::policy::{ProtectionFact, RebuildCost};
use svalnir_core::process::Uid;
use svalnir_core::quantity::{Bytes, EntryCount, Nanoseconds};
use svalnir_core::rule::{
    ActivityCheck, ActivityProtocol, AgeBasis, ApprovedRoot, DeletionMethod, HardLinkPolicy,
    LayoutSupport, LifecycleState, OwnerAttribution, Retention, RootBase, Rule, RuleBudget,
    RuleDeclaration, RuleExclusions, RuleMode, RuleOwner, RuleRef,
};

pub use references::{
    MAX_MANIFEST_BYTES, MAX_MANIFESTS, Reference, ReferenceProblem, hub_revisions,
    is_hub_blob_name, is_ollama_blob_name, ollama_manifests, referenced_blobs,
};

use super::registry::RegistryError;
use super::unit::{ObjectKind, ObjectSnapshot, WalkStop, lstat, walk_local};
use super::xcode::ProducerProcesses;
use crate::platform::volume::{MountTable, MountTableSource};
use crate::protection::ProtectedLocations;
use crate::scan::CancellationToken;

/// The identity of the rule.
pub const MODEL_STORE_RULE_ID: &str = "models.store-inventory";

/// The revision of the rule.
pub const MODEL_STORE_RULE_REVISION: &str = "r1";

/// The largest number of repositories of the hub cache that the inventory
/// reads.
pub const MAX_HUB_REPOSITORIES: usize = 4_096;

/// The largest number of blobs of one blob directory that the inventory
/// reads.
pub const MAX_STORE_BLOBS: usize = 100_000;

/// The kind of a model store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreKind {
    /// An Ollama store: `manifests` and `blobs`.
    Ollama,
    /// The Hugging Face hub cache: one directory for each repository, each
    /// with `blobs`, `refs`, and `snapshots`.
    HuggingFaceHub,
}

/// One documented model store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ModelStoreSpec {
    /// The kind.
    pub kind: StoreKind,
    /// The name of the producer.
    pub name: &'static str,
    /// The layout name of the declaration.
    pub layout: &'static str,
    /// The default location, relative to the home directory.
    pub root: &'static str,
    /// The file names of the executables of a model server of the store.
    pub processes: &'static [&'static str],
    /// The owner workflow, as a text for the user. Svalnir does not run it.
    pub owner_workflow: &'static str,
}

/// The stores of this revision.
pub const MODEL_STORES: [ModelStoreSpec; 2] = [
    ModelStoreSpec {
        kind: StoreKind::Ollama,
        name: "Ollama",
        layout: "ollama-manifest",
        root: ".ollama/models",
        processes: &["ollama", "Ollama"],
        owner_workflow: "Run `ollama list` to see the models, then `ollama rm MODEL` to remove one. The server removes the blobs that no manifest names at its next start. Svalnir does not run them.",
    },
    ModelStoreSpec {
        kind: StoreKind::HuggingFaceHub,
        name: "Hugging Face hub cache",
        layout: "huggingface-revision",
        root: ".cache/huggingface/hub",
        processes: &[],
        owner_workflow: "Run `hf cache ls` to see the repositories and revisions, then `hf cache rm` for a repository or a revision, or `hf cache prune` for the revisions that no branch or tag names. Svalnir does not run them.",
    },
];

/// The bytes of a set of blobs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct BlobBytes {
    /// The number of blobs.
    pub blobs: u64,
    /// The sum of `st_size`.
    pub logical: Bytes,
    /// The sum of `st_blocks * 512`. `None` when one of them is not known.
    pub allocated: Option<Bytes>,
}

impl BlobBytes {
    fn add(&mut self, blob: &BlobFacts) {
        self.blobs = self.blobs.saturating_add(1);
        self.logical = Bytes::new(self.logical.get().saturating_add(blob.logical));
        self.allocated = self
            .allocated
            .zip(blob.allocated)
            .map(|(sum, bytes)| Bytes::new(sum.get().saturating_add(bytes)));
    }

    fn merge(&mut self, other: Self) {
        self.blobs = self.blobs.saturating_add(other.blobs);
        self.logical = Bytes::new(self.logical.get().saturating_add(other.logical.get()));
        self.allocated = self
            .allocated
            .zip(other.allocated)
            .map(|(sum, bytes)| Bytes::new(sum.get().saturating_add(bytes.get())));
    }

    fn empty() -> Self {
        Self {
            blobs: 0,
            logical: Bytes::new(0),
            allocated: Some(Bytes::new(0)),
        }
    }
}

/// One manifest or revision of a store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModelEntry {
    /// The name: `HOST/NAMESPACE/MODEL:TAG` for Ollama, and
    /// `REPOSITORY@REVISION` for the hub cache.
    pub name: String,
    /// The layout.
    pub layout: &'static str,
    /// The path of the manifest file or of the revision directory.
    pub path: PathBuf,
    /// The refs of the repository that name the revision (hub cache only).
    pub refs: Vec<String>,
    /// The blobs that only this entry names, and the regular files of a
    /// revision that are not links to a blob.
    pub private: BlobBytes,
    /// The blobs that this entry names and another entry also names.
    pub shared: BlobBytes,
    /// The number of blobs that the entry names and the store does not
    /// have as a regular file of the user: absent, a link to the shared
    /// blob store of the hub cache, or another object.
    pub blobs_not_measured: u64,
}

/// The result of one store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StoreOutcome {
    /// The store was read.
    Read {
        /// The entries, in path order.
        entries: Vec<ModelEntry>,
        /// The blobs that no entry names. Partial downloads are not in it.
        unreferenced: BlobBytes,
    },
    /// No directory is at the location.
    Absent,
    /// The location or its references failed a check. The reason is a
    /// stable name.
    Refused {
        /// The reason.
        reason: &'static str,
    },
}

/// Whether a model server of the store runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerState {
    /// A process of the server runs.
    Running,
    /// A complete inventory has no process of the server.
    NotRunning,
    /// The inventory is not complete.
    Unknown,
    /// The store has no server.
    NotApplicable,
}

/// One store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StoreReport {
    /// The facts of the store.
    pub store: ModelStoreSpec,
    /// The location, when the home directory is known.
    pub path: Option<PathBuf>,
    /// Whether a model server runs. A running server can write the store
    /// during the inspection, and it refuses each unit of
    /// `models.unreferenced-blobs`.
    pub server: ServerState,
    /// The result.
    pub outcome: StoreOutcome,
}

/// The inventory of `models.store-inventory`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModelStoreInspection {
    /// The exact rule revision.
    pub rule: RuleRef,
    /// Each layout of the declaration with its lifecycle state.
    pub layouts: Vec<LayoutSupport>,
    /// Each store, in the sequence of [`MODEL_STORES`].
    pub stores: Vec<StoreReport>,
}

/// The host facts of the inventory.
#[derive(Clone, Copy)]
#[expect(
    missing_debug_implementations,
    reason = "the process evidence is a function with no `Debug` bound"
)]
pub struct ModelStoreHost<'a> {
    /// The user. Each directory that the inventory reads must have this
    /// owner.
    pub principal: Uid,
    /// The home directory and the state directory, resolved.
    pub locations: &'a ProtectedLocations,
    /// The paths of `[protections]` and of the disk guard exclusions. A
    /// store that one of them holds or is in is refused.
    pub user_exclusions: &'a [PathBuf],
    /// Whether a process of the user runs an executable of these names.
    pub processes: &'a dyn Fn(&[&str]) -> ProducerProcesses,
}

/// The rule `models.store-inventory`.
#[derive(Debug, Clone)]
pub struct ModelStoreRule {
    rule: Rule,
}

impl ModelStoreRule {
    /// Makes the rule with the declaration of this build: the inspection
    /// mode only, and each layout `proposed`.
    pub(super) fn new() -> Result<Self, RegistryError> {
        Ok(Self {
            rule: Checked::new(declaration()?).map_err(RegistryError::Incomplete)?,
        })
    }

    /// The checked declaration of the rule revision.
    pub fn rule(&self) -> &Rule {
        &self.rule
    }

    /// The inventory of each store. Read-only.
    #[must_use]
    pub fn inspect(
        &self,
        host: ModelStoreHost<'_>,
        cancel: &CancellationToken,
    ) -> ModelStoreInspection {
        self.inspect_with_mounts(host, cancel, MountTable::read)
    }

    /// [`ModelStoreRule::inspect`] with another source of the mount table.
    pub(crate) fn inspect_with_mounts(
        &self,
        host: ModelStoreHost<'_>,
        cancel: &CancellationToken,
        mounts: MountTableSource,
    ) -> ModelStoreInspection {
        let table: Option<MountTable> = mounts().ok();
        let stores: Vec<StoreReport> = MODEL_STORES
            .iter()
            .map(|store| {
                let path: Option<PathBuf> = host
                    .locations
                    .home_directory()
                    .map(|home| home.join(store.root));
                let server: ServerState = if store.processes.is_empty() {
                    ServerState::NotApplicable
                } else {
                    match (host.processes)(store.processes) {
                        ProducerProcesses::Running => ServerState::Running,
                        ProducerProcesses::NotRunning => ServerState::NotRunning,
                        ProducerProcesses::Unknown => ServerState::Unknown,
                    }
                };
                let outcome: StoreOutcome = match (&path, &table) {
                    _ if cancel.is_cancelled() => StoreOutcome::Refused {
                        reason: "cancelled",
                    },
                    (None, _) => StoreOutcome::Refused {
                        reason: "home_unknown",
                    },
                    (Some(_), None) => StoreOutcome::Refused {
                        reason: "root_locality_unknown",
                    },
                    (Some(path), Some(table)) => read_store(host, store, path, table),
                };
                StoreReport {
                    store: *store,
                    path,
                    server,
                    outcome,
                }
            })
            .collect();
        ModelStoreInspection {
            rule: self.rule.reference.clone(),
            layouts: self.rule.layouts.clone(),
            stores,
        }
    }
}

/// The declaration: the inspection mode only. The retention, the activity,
/// and the budget are the values of a rule that removes nothing.
fn declaration() -> Result<RuleDeclaration, RegistryError> {
    let path = |text: &str| {
        LosslessPath::from_bytes(text).map_err(|_| RegistryError::Declaration("a path"))
    };
    Ok(RuleDeclaration {
        reference: RuleRef {
            id: RuleId::new(MODEL_STORE_RULE_ID)
                .map_err(|_| RegistryError::Declaration("the rule identity"))?,
            revision: RuleRevisionId::new(MODEL_STORE_RULE_REVISION)
                .map_err(|_| RegistryError::Declaration("the rule revision"))?,
        },
        owner: RuleOwner {
            producer: "model-store".to_owned(),
            attribution: OwnerAttribution::ProducerLayout,
        },
        layouts: MODEL_STORES
            .iter()
            .map(|store| LayoutSupport {
                layout: store.layout.to_owned(),
                lifecycle: LifecycleState::Proposed,
                hard_links: HardLinkPolicy::Refuse,
            })
            .collect(),
        roots: MODEL_STORES
            .iter()
            .map(|store| {
                Ok(ApprovedRoot {
                    base: RootBase::UserHome,
                    relative: path(store.root)?,
                })
            })
            .collect::<Result<Vec<ApprovedRoot>, RegistryError>>()?,
        retention: Retention {
            age_basis: AgeBasis::FilesystemMetadata,
            minimum_age: Nanoseconds::new(3_600_000_000_000),
        },
        activity: ActivityProtocol {
            checks: vec![ActivityCheck::ProducerProcessAbsent],
            quiescence: Nanoseconds::new(600_000_000_000),
            evidence_expiry: Nanoseconds::new(30_000_000_000),
        },
        exclusions: RuleExclusions {
            descendants: Vec::new(),
            supported_object_types: vec![FileObjectType::RegularFile],
            skip_hard_linked: true,
        },
        modes: vec![RuleMode::Inspection],
        deletion_method: DeletionMethod::BoundedUnlink,
        executor: ExecutorRole::User,
        rebuild_cost: RebuildCost::High,
        budget: RuleBudget {
            per_candidate: WorkCharge::new(Bytes::new(200 << 30), EntryCount::new(100_000)),
            per_pass: WorkCharge::new(Bytes::new(400 << 30), EntryCount::new(200_000)),
            measurement_expiry: Nanoseconds::new(600_000_000_000),
        },
    })
}

/// The entries of a store that was read, for a test.
#[cfg(test)]
fn model_entries_for_test(outcome: &StoreOutcome) -> &[ModelEntry] {
    match outcome {
        StoreOutcome::Read { entries, .. } => entries,
        other => panic!("the store was not read: {other:?}"),
    }
}

/// The size of one blob file.
#[derive(Debug, Clone, Copy)]
struct BlobFacts {
    logical: u64,
    allocated: Option<u64>,
}

/// The checks of the location of a store, then its read.
fn read_store(
    host: ModelStoreHost<'_>,
    store: &ModelStoreSpec,
    path: &Path,
    mounts: &MountTable,
) -> StoreOutcome {
    let refused = |reason: &'static str| StoreOutcome::Refused { reason };
    if host.locations.of_text(path) != ProtectionFact::NotProtected {
        return refused("root_protected");
    }
    if host
        .user_exclusions
        .iter()
        .any(|excluded| path.starts_with(excluded) || excluded.starts_with(path))
    {
        return refused("root_excluded");
    }
    let snapshot: ObjectSnapshot = match walk_local(path, mounts) {
        Ok(snapshot) => snapshot,
        Err(WalkStop::Absent) => return StoreOutcome::Absent,
        Err(WalkStop::LinkInAncestor) => return refused("root_not_plain"),
        Err(WalkStop::NotLocal) => return refused("root_not_local"),
        Err(WalkStop::LocalityUnknown) => return refused("root_locality_unknown"),
        Err(WalkStop::Failed(_)) => return refused("root_not_readable"),
    };
    match snapshot.kind {
        ObjectKind::Directory => {}
        ObjectKind::SymbolicLink => return refused("root_symbolic_link"),
        ObjectKind::RegularFile | ObjectKind::Other => return refused("root_not_directory"),
    }
    if snapshot.owner != host.principal {
        return refused("root_owner");
    }
    let result: Result<StoreOutcome, ReferenceProblem> = match store.kind {
        StoreKind::Ollama => read_ollama(store, path),
        StoreKind::HuggingFaceHub => read_hub(store, path, host.principal),
    };
    result.unwrap_or_else(|problem| refused(problem.name()))
}

/// The child directory `name` of `parent`: `None` when it is absent. A
/// symbolic link, another object, and a directory on another device than
/// `parent` refuse the read, so the inventory never follows a link to
/// another filesystem.
fn plain_directory(parent: &Path, name: &str) -> Result<Option<PathBuf>, ReferenceProblem> {
    use std::os::unix::fs::MetadataExt as _;
    let device: u64 = std::fs::symlink_metadata(parent)
        .map_err(|_| ReferenceProblem::NotReadable)?
        .dev();
    let path: PathBuf = parent.join(name);
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_dir() && metadata.dev() == device => Ok(Some(path)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => Err(ReferenceProblem::NotReadable),
    }
}

/// The regular blob files of the user in the directory `blobs` of `store`
/// whose names `valid` accepts, by name. Another object, a file of another
/// owner, and a name that is not valid are not in the map.
fn blob_files(
    store: &Path,
    principal: Uid,
    valid: fn(&str) -> bool,
) -> Result<BTreeMap<OsString, BlobFacts>, ReferenceProblem> {
    let mut found: BTreeMap<OsString, BlobFacts> = BTreeMap::new();
    let Some(blobs) = plain_directory(store, "blobs")? else {
        return Ok(found);
    };
    let listing = std::fs::read_dir(&blobs).map_err(|_| ReferenceProblem::NotReadable)?;
    for (count, entry) in listing.enumerate() {
        if count >= MAX_STORE_BLOBS {
            return Err(ReferenceProblem::Bound);
        }
        let entry = entry.map_err(|_| ReferenceProblem::NotReadable)?;
        let name: OsString = entry.file_name();
        if !name.to_str().is_some_and(valid) {
            continue;
        }
        let Ok(snapshot) = lstat(&entry.path()) else {
            continue;
        };
        if snapshot.kind == ObjectKind::RegularFile && snapshot.owner == principal {
            found.insert(
                name,
                BlobFacts {
                    logical: snapshot.size,
                    allocated: snapshot.allocated,
                },
            );
        }
    }
    Ok(found)
}

/// The figures of the entries of one set of references that share one
/// blob directory: each blob that one reference names is private to it,
/// and each blob that two or more references name is shared.
fn figures(
    references: &[Reference],
    blobs: &BTreeMap<OsString, BlobFacts>,
) -> (Vec<(BlobBytes, BlobBytes, u64)>, BlobBytes) {
    let mut count: BTreeMap<&OsString, usize> = BTreeMap::new();
    for reference in references {
        for blob in &reference.blobs {
            *count.entry(blob).or_insert(0) += 1;
        }
    }
    let rows = references
        .iter()
        .map(|reference| {
            let mut private: BlobBytes = BlobBytes::empty();
            let mut shared: BlobBytes = BlobBytes::empty();
            let mut missing: u64 = 0;
            for blob in &reference.blobs {
                match blobs.get(blob) {
                    Some(facts) if count.get(blob).copied().unwrap_or(0) > 1 => shared.add(facts),
                    Some(facts) => private.add(facts),
                    None => missing = missing.saturating_add(1),
                }
            }
            for file in &reference.own_files {
                if let Ok(snapshot) = lstat(file) {
                    private.add(&BlobFacts {
                        logical: snapshot.size,
                        allocated: snapshot.allocated,
                    });
                }
            }
            (private, shared, missing)
        })
        .collect();
    let mut unreferenced: BlobBytes = BlobBytes::empty();
    for (name, facts) in blobs {
        if !count.contains_key(name) {
            unreferenced.add(facts);
        }
    }
    (rows, unreferenced)
}

/// The inventory of an Ollama store.
fn read_ollama(store: &ModelStoreSpec, path: &Path) -> Result<StoreOutcome, ReferenceProblem> {
    // A newer Ollama keeps its named manifests as blobs below
    // `manifests-v2`, which this revision does not read.
    if std::fs::symlink_metadata(path.join("manifests-v2")).is_ok() {
        return Ok(StoreOutcome::Refused {
            reason: "manifest_layout_unsupported",
        });
    }
    let references: Vec<Reference> = match plain_directory(path, "manifests")? {
        Some(_) => ollama_manifests(path)?,
        None => Vec::new(),
    };
    let principal: Uid = Uid::new(std::os::unix::fs::MetadataExt::uid(
        &std::fs::symlink_metadata(path).map_err(|_| ReferenceProblem::NotReadable)?,
    ));
    let blobs = blob_files(path, principal, is_ollama_blob_name)?;
    let (rows, unreferenced) = figures(&references, &blobs);
    let entries: Vec<ModelEntry> = references
        .iter()
        .zip(rows)
        .map(|(reference, (private, shared, missing))| ModelEntry {
            name: ollama_name(&reference.relative),
            layout: store.layout,
            path: reference.path.clone(),
            refs: Vec::new(),
            private,
            shared,
            blobs_not_measured: missing,
        })
        .collect();
    Ok(StoreOutcome::Read {
        entries,
        unreferenced,
    })
}

/// `HOST/NAMESPACE/MODEL:TAG` of the manifest path relative to
/// `manifests`.
fn ollama_name(relative: &Path) -> String {
    let text: String = relative.to_string_lossy().into_owned();
    match text.rsplit_once('/') {
        Some((model, tag)) => format!("{model}:{tag}"),
        None => text,
    }
}

/// The inventory of the hub cache: each revision of each repository.
fn read_hub(
    store: &ModelStoreSpec,
    path: &Path,
    principal: Uid,
) -> Result<StoreOutcome, ReferenceProblem> {
    let mut names: Vec<OsString> = Vec::new();
    for (count, entry) in std::fs::read_dir(path)
        .map_err(|_| ReferenceProblem::NotReadable)?
        .enumerate()
    {
        if count >= MAX_HUB_REPOSITORIES {
            return Err(ReferenceProblem::Bound);
        }
        let entry = entry.map_err(|_| ReferenceProblem::NotReadable)?;
        let name: OsString = entry.file_name();
        let is_repository: bool = name.to_str().is_some_and(|name| {
            ["models--", "datasets--", "spaces--"]
                .iter()
                .any(|prefix| name.starts_with(prefix))
        }) && std::fs::symlink_metadata(entry.path())
            .is_ok_and(|meta| meta.is_dir());
        if is_repository {
            names.push(name);
        }
    }
    names.sort();
    let mut entries: Vec<ModelEntry> = Vec::new();
    let mut unreferenced: BlobBytes = BlobBytes::empty();
    for name in names {
        let repository: PathBuf = path.join(&name);
        let references: Vec<Reference> = match plain_directory(&repository, "snapshots")? {
            Some(_) => hub_revisions(&repository)?,
            None => Vec::new(),
        };
        let blobs = blob_files(&repository, principal, is_hub_blob_name)?;
        let refs: BTreeMap<String, Vec<String>> = match plain_directory(&repository, "refs")? {
            Some(top) => hub_refs(&top),
            None => BTreeMap::new(),
        };
        let (rows, repository_unreferenced) = figures(&references, &blobs);
        unreferenced.merge(repository_unreferenced);
        for (reference, (private, shared, missing)) in references.iter().zip(rows) {
            let revision: String = reference.relative.to_string_lossy().into_owned();
            entries.push(ModelEntry {
                name: format!("{}@{revision}", name.to_string_lossy()),
                layout: store.layout,
                path: reference.path.clone(),
                refs: refs.get(&revision).cloned().unwrap_or_default(),
                private,
                shared,
                blobs_not_measured: missing,
            });
        }
    }
    Ok(StoreOutcome::Read {
        entries,
        unreferenced,
    })
}

/// The refs of a repository of the hub cache, by revision: each regular
/// file below its directory `top` (`refs`), at most 4 KiB, whose text is
/// the revision. The read follows no symbolic link.
fn hub_refs(top: &Path) -> BTreeMap<String, Vec<String>> {
    let mut refs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut pending: Vec<(PathBuf, usize)> = vec![(PathBuf::new(), 0)];
    let mut read: usize = 0;
    while let Some((relative, depth)) = pending.pop() {
        let Ok(listing) = std::fs::read_dir(top.join(&relative)) else {
            continue;
        };
        for entry in listing.filter_map(Result::ok) {
            read = read.saturating_add(1);
            if read > 1_024 {
                return refs;
            }
            let child: PathBuf = relative.join(entry.file_name());
            let Ok(metadata) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if metadata.is_dir() && depth < 4 {
                pending.push((child, depth + 1));
            } else if metadata.is_file()
                && metadata.len() <= 4_096
                && let Ok(text) = std::fs::read_to_string(entry.path())
            {
                refs.entry(text.trim().to_owned())
                    .or_default()
                    .push(child.to_string_lossy().into_owned());
            }
        }
    }
    for names in refs.values_mut() {
        names.sort();
    }
    refs
}
