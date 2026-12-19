//! The clear rules of `docs/CLEANUP_RULES.md` section 12, "Clear rules".
//!
//! A clear rule is for a producer that has no cleanup command that is safe
//! to run: the rule removes the contents of one cache directory of the
//! producer, also data that a project uses now, so that the next build
//! downloads or makes it again. A clear rule is manual only (owner decision
//! of 2026-11-22):
//!
//! - Its declaration has the inspection mode and the manual eviction, and
//!   no automatic mode. A fixture lifecycle state of a test build gives it
//!   at most `manual_action_validated`.
//! - The discovery for an eviction examines it only for a manual eviction,
//!   never for known candidates (an automatic operation), and
//!   [`crate::rules::automatic_roots`] approves none of its roots.
//! - A client plans it only when the user gives the explicit consent
//!   (`clean plan --mode evict --include-clear`).
//!
//! Each layout is `proposed`: no validation record exists, so a released
//! build refuses the `evict` mode for each clear rule.
//!
//! # Roots
//!
//! The root of a rule is the cache directory whose contents the rule
//! removes. It comes from the documented default location of the producer
//! below the home directory ([`ClearSpec::roots`]), or, for
//! `maven.repository`, from `localRepository` of `~/.m2/settings.xml`. The
//! rule runs no producer tool (`zig env`, `gem env`, `deno info`) and
//! reads no environment variable: the environment of the agent or of a
//! client is not the environment of the shell of the user. A location that
//! only an environment variable moves (`CARGO_HOME`, `GRADLE_USER_HOME`,
//! `DENO_DIR`, `ZIG_GLOBAL_CACHE_DIR`, `HEX_HOME`, `REBAR_CACHE_DIR`,
//! `NUGET_PACKAGES`) is not covered. A component `*` of a default location
//! stands for each directory at that place, to a bound, for example each
//! Ruby version of `~/.rbenv/versions`.
//!
//! # Units
//!
//! A unit is one child of a root. The root itself is never a unit, so the
//! directory stays and only its contents go. A child whose name the rule
//! keeps ([`ClearSpec::keep`]) is never a unit. A unit that holds a Git
//! repository at any depth is refused by the measurement and by the
//! executor (section 6, "Repositories in a unit"), and a unit with a file
//! of [`ClearSpec::refuse_names`] at any depth is refused with
//! `protected_data`.

mod discover;
mod inventory;
mod workspace;

#[cfg(test)]
mod catalog_tests;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod xcode_tests;

#[cfg(test)]
mod version_tests;

use std::path::{Component, Path, PathBuf};

use serde::Serialize;
use svalnir_core::action::{Checked, ExecutorRole, FileObjectType, WorkCharge};
use svalnir_core::file::LosslessPath;
use svalnir_core::id::{RuleId, RuleRevisionId};
use svalnir_core::policy::RebuildCost;
use svalnir_core::quantity::{Bytes, EntryCount, Nanoseconds};
use svalnir_core::rule::version::{
    ActiveLink, ActiveVersion, Version, VersionNameForm, VersionStanding, VersionedInstallation,
    standings,
};
use svalnir_core::rule::{
    ActivityCheck, ActivityProtocol, AgeBasis, ApprovedRoot, DeletionMethod, HardLinkPolicy,
    LayoutSupport, LifecycleState, OwnerAttribution, Retention, RootBase, Rule, RuleBudget,
    RuleDeclaration, RuleExclusions, RuleMode, RuleOwner, RuleRef,
};

pub use discover::recheck_unit;
pub(in crate::rules) use discover::{ClearDiscoveryInput, ProducerEvidence};
pub use inventory::{MAX_DEFAULT_RECORD_BYTES, VersionEntry, is_inventory_rule, version_entry};
pub use workspace::{FolderState, MAX_WORKSPACE_RECORD_BYTES, WorkspaceFolder, workspace_folder};

use super::caches::LocationForm;
use super::registry::RegistryError;

/// The revision of each rule of this module, except `swiftpm.cache` and
/// `maven.repository`.
pub const CLEAR_RULE_REVISION: &str = "r1";

/// The revision of `maven.repository`. Revision `r2` counts each entry of a
/// version directory against the probe bound, so an artifact whose version
/// directory has more entries than the bound is not a unit.
pub const MAVEN_REPOSITORY_REVISION: &str = "r2";

/// The revision of `swiftpm.cache`. Revision `r2` admits the bare mirrors
/// of the child `repositories` through the pin-less check of
/// `docs/CLEANUP_RULES.md` section 6.
pub const SWIFTPM_CACHE_REVISION: &str = "r2";

/// The revision of the rule of `spec`.
#[must_use]
pub fn revision_of_spec(spec: &ClearSpec) -> &'static str {
    if spec.id == SWIFTPM_CACHE_RULE_ID {
        SWIFTPM_CACHE_REVISION
    } else if spec.id == MAVEN_REPOSITORY_RULE_ID {
        MAVEN_REPOSITORY_REVISION
    } else {
        CLEAR_RULE_REVISION
    }
}

/// Whether the unit `relative` of the rule of `spec` is the one that the
/// exception for the bare mirrors of Swift Package Manager applies to:
/// the child `repositories` of the shared cache.
#[must_use]
pub fn admits_repositories(spec: &ClearSpec, relative: &Path) -> bool {
    spec.id == SWIFTPM_CACHE_RULE_ID && relative == Path::new("repositories")
}

/// The identity of the rule for the registry cache of Cargo.
pub const CARGO_REGISTRY_RULE_ID: &str = "cargo.registry-cache";
/// The identity of the rule for the caches of the Gradle user home.
pub const GRADLE_CACHES_RULE_ID: &str = "gradle.caches";
/// The identity of the rule for the local repository of Maven.
pub const MAVEN_REPOSITORY_RULE_ID: &str = "maven.repository";
/// The identity of the rule for the `.gem` copies of `RubyGems`.
pub const RUBYGEMS_CACHE_RULE_ID: &str = "rubygems.cache";
/// The identity of the rule for the remote modules of Deno.
pub const DENO_REMOTE_RULE_ID: &str = "deno.remote";
/// The identity of the rule for the npm cache of Deno.
pub const DENO_NPM_RULE_ID: &str = "deno.npm";
/// The identity of the rule for the emitted code of Deno.
pub const DENO_GEN_RULE_ID: &str = "deno.gen";
/// The identity of the rule for the global packages of `NuGet`.
pub const NUGET_PACKAGES_RULE_ID: &str = "nuget.packages";
/// The identity of the rule for the HTTP cache of `NuGet`.
pub const NUGET_HTTP_CACHE_RULE_ID: &str = "nuget.http-cache";
/// The identity of the rule for the shared cache of Swift Package Manager.
pub const SWIFTPM_CACHE_RULE_ID: &str = "swiftpm.cache";
/// The identity of the rule for the global cache of Zig.
pub const ZIG_GLOBAL_CACHE_RULE_ID: &str = "zig.global-cache";
/// The identity of the rule for the package cache of Hex.
pub const HEX_PACKAGES_RULE_ID: &str = "hex.packages";
/// The identity of the rule for the Hex cache of rebar3.
pub const REBAR3_HEX_RULE_ID: &str = "rebar3.hex";
/// The identity of the rule for the install cache of Bun.
pub const BUN_CACHE_RULE_ID: &str = "bun.cache";
/// The identity of the rule for the global cache of Yarn 2 and later.
pub const YARN_BERRY_CACHE_RULE_ID: &str = "yarn.berry-cache";
/// The identity of the rule for the installs of `npx`.
pub const NPM_NPX_CACHE_RULE_ID: &str = "npm.npx-cache";
/// The identity of the rule for the browser builds of Playwright.
pub const PLAYWRIGHT_BROWSERS_RULE_ID: &str = "playwright.browsers";
/// The identity of the rule for the headers that node-gyp downloads.
pub const NODE_GYP_HEADERS_RULE_ID: &str = "node-gyp.headers";
/// The identity of the rule for the downloads of `@electron/get`.
pub const ELECTRON_DOWNLOADS_RULE_ID: &str = "electron.download-cache";
/// The identity of the rule for the emulator downloads of Firebase.
pub const FIREBASE_EMULATORS_RULE_ID: &str = "firebase.emulators";
/// The identity of the rule for the package managers of Corepack.
pub const COREPACK_CACHE_RULE_ID: &str = "corepack.cache";
/// The identity of the rule for the downloaded distributions of Poetry.
pub const POETRY_ARTIFACTS_RULE_ID: &str = "poetry.artifacts";
/// The identity of the rule for the package archives of conda.
pub const CONDA_PACKAGE_ARCHIVES_RULE_ID: &str = "conda.package-archives";
/// The identity of the rule for the source archives of pyenv.
pub const PYENV_DOWNLOADS_RULE_ID: &str = "pyenv.download-cache";
/// The identity of the rule for the hook repositories of pre-commit.
pub const PRE_COMMIT_REPOSITORIES_RULE_ID: &str = "pre-commit.repositories";
/// The identity of the rule for the unreferenced blobs of a model store.
pub const MODEL_UNREFERENCED_BLOBS_RULE_ID: &str = "models.unreferenced-blobs";
/// The identity of the rule for the scratch files of Claude Code.
pub const CLAUDE_CODE_SCRATCH_RULE_ID: &str = "claude-code.scratch";

/// The identity of the rule for the device support folders of Xcode.
pub const XCODE_DEVICE_SUPPORT_RULE_ID: &str = "xcode.device-support";
/// The identity of the rule for the cache directory of Xcode.
pub const XCODE_CACHE_RULE_ID: &str = "xcode.cache";
/// The identity of the rule for the module cache of the `DerivedData` root.
pub const XCODE_MODULE_CACHE_RULE_ID: &str = "xcode.module-cache";
/// The identity of the rule for the compilation cache of the
/// `DerivedData` root.
pub const XCODE_COMPILATION_CACHE_RULE_ID: &str = "xcode.compilation-cache";
/// The identity of the rule for the preview and Interface Builder support
/// devices of Xcode.
pub const XCODE_PREVIEW_SUPPORT_RULE_ID: &str = "xcode.preview-support";
/// The identity of the rule for the documentation cache of Xcode.
pub const XCODE_DOCUMENTATION_CACHE_RULE_ID: &str = "xcode.documentation-cache";
/// The identity of the rule for the cache directory of the simulator.
pub const SIMULATOR_CACHES_RULE_ID: &str = "simulator.caches";
/// The identity of the inspection of the archives of Xcode.
pub const XCODE_ARCHIVES_RULE_ID: &str = "xcode.archives";

/// The identity of the rule for the old Gradle wrapper distributions.
pub const GRADLE_WRAPPER_DISTS_RULE_ID: &str = "gradle.wrapper-dists";
/// The identity of the rule for the old versions of the Android `NDK`.
pub const ANDROID_NDK_RULE_ID: &str = "android.ndk";
/// The identity of the rule for the caches of older `JetBrains` IDE versions.
pub const JETBRAINS_CACHES_RULE_ID: &str = "jetbrains.caches";
/// The identity of the rule for the old versions of Claude Code.
pub const CLAUDE_CODE_VERSIONS_RULE_ID: &str = "claude-code.versions";
pub const GRADLE_JDKS_RULE_ID: &str = "gradle.jdks";
pub const ANDROID_BUILD_CACHE_RULE_ID: &str = "android.build-cache";
pub const DART_PUB_CACHE_RULE_ID: &str = "dart.pub-cache";
pub const COURSIER_CACHE_RULE_ID: &str = "coursier.cache";
pub const IVY_CACHE_RULE_ID: &str = "ivy.cache";
pub const ELECTRON_HTTP_CACHES_RULE_ID: &str = "electron.http-caches";
pub const EDITOR_CACHES_RULE_ID: &str = "editor.caches";
pub const EDITOR_WORKSPACE_STORAGE_RULE_ID: &str = "editor.workspace-storage";
pub const COMPOSER_FILES_RULE_ID: &str = "composer.files";
pub const CABAL_PACKAGES_RULE_ID: &str = "cabal.packages";
pub const PYENV_VERSIONS_RULE_ID: &str = "pyenv.versions";
pub const RBENV_VERSIONS_RULE_ID: &str = "rbenv.versions";
pub const NODENV_VERSIONS_RULE_ID: &str = "nodenv.versions";
pub const RUSTUP_TOOLCHAINS_RULE_ID: &str = "rustup.toolchains";
pub const ANDROID_AVD_RULE_ID: &str = "android.avd";
pub const NVM_VERSIONS_RULE_ID: &str = "nvm.versions";
pub const USER_JDKS_RULE_ID: &str = "java.user-jdks";
pub const SDKMAN_CANDIDATES_RULE_ID: &str = "sdkman.candidates";
pub const ASDF_INSTALLS_RULE_ID: &str = "asdf.installs";
pub const MISE_INSTALLED_VERSIONS_RULE_ID: &str = "mise.installed-versions";
pub const LIMA_DOWNLOADS_RULE_ID: &str = "lima.download-cache";
pub const COLIMA_DOWNLOADS_RULE_ID: &str = "colima.download-cache";
pub const SCCACHE_RULE_ID: &str = "sccache.cache";

pub const JULIA_COMPILED_RULE_ID: &str = "julia.compiled";

/// The versioned installation of each rule of this module that has one
/// (`docs/CLEANUP_RULES.md` section 12, "Superseded versions").
const VERSIONED: [(&str, VersionedInstallation); 4] = [
    (
        GRADLE_WRAPPER_DISTS_RULE_ID,
        VersionedInstallation {
            names: VersionNameForm::Affixed {
                prefix: "gradle-",
                suffixes: &["-bin", "-all"],
            },
            keep_newest: 2,
            active: None,
        },
    ),
    (
        ANDROID_NDK_RULE_ID,
        VersionedInstallation {
            names: VersionNameForm::Whole,
            keep_newest: 1,
            active: None,
        },
    ),
    (
        JETBRAINS_CACHES_RULE_ID,
        VersionedInstallation {
            names: VersionNameForm::ProductThenVersion,
            keep_newest: 1,
            active: None,
        },
    ),
    (
        CLAUDE_CODE_VERSIONS_RULE_ID,
        VersionedInstallation {
            names: VersionNameForm::Whole,
            keep_newest: 1,
            // `~/.local/bin/claude`, three levels above
            // `~/.local/share/claude/versions`.
            active: Some(ActiveLink {
                up: 3,
                link: "bin/claude",
            }),
        },
    ),
];

/// The versioned installation of the rule `id`, when it has one.
#[must_use]
pub fn versioned_of(id: &str) -> Option<&'static VersionedInstallation> {
    VERSIONED
        .iter()
        .find(|(rule, _)| *rule == id)
        .map(|(_, versioned)| versioned)
}

/// The active version of a versioned installation, as the root shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActiveState {
    /// No link is declared, or the link does not exist.
    None,
    /// The child of the root with this name.
    Named(String),
    /// The link exists and its target cannot be resolved, or the link is
    /// not a symbolic link.
    Unknown,
}

impl ActiveState {
    /// The form of [`standings`].
    #[must_use]
    pub fn as_version(&self) -> ActiveVersion<'_> {
        match self {
            Self::None => ActiveVersion::None,
            Self::Named(name) => ActiveVersion::Named(name),
            Self::Unknown => ActiveVersion::Unknown,
        }
    }
}

/// The active version below `root` of `versioned`: the child of the root
/// that the target of the active link is or is in, with the symbolic links
/// of the target and of the root resolved. A link whose target is outside
/// the root names no version of the root.
#[must_use]
pub fn active_state(versioned: &VersionedInstallation, root: &Path) -> ActiveState {
    let Some(link) = versioned.active else {
        return ActiveState::None;
    };
    let Some(base) = root.ancestors().nth(link.up) else {
        return ActiveState::Unknown;
    };
    let path: PathBuf = base.join(link.link);
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return ActiveState::None,
        Err(_) => return ActiveState::Unknown,
        Ok(metadata) if !metadata.file_type().is_symlink() => return ActiveState::Unknown,
        Ok(_) => {}
    }
    let (Ok(target), Ok(root)) = (std::fs::canonicalize(&path), std::fs::canonicalize(root)) else {
        return ActiveState::Unknown;
    };
    match target.strip_prefix(&root) {
        Ok(relative) => relative
            .components()
            .next()
            .and_then(|component| component.as_os_str().to_str())
            .map_or(ActiveState::Unknown, |name| {
                ActiveState::Named(name.to_owned())
            }),
        Err(_) => ActiveState::None,
    }
}

/// The standing of each name of `names`, the children of the root `root`
/// of the rule `spec`, or `None` when the rule has no versioned
/// installation. A name that is not UTF-8 has no version.
#[must_use]
pub fn version_standings(
    spec: &ClearSpec,
    root: &Path,
    names: &[PathBuf],
) -> Option<Vec<VersionStanding>> {
    let versioned: &VersionedInstallation = versioned_of(spec.id)?;
    let active: ActiveState = active_state(versioned, root);
    // Only a child that can be a unit counts as a version: a symbolic
    // link, an object of another form, or a directory with no marker entry
    // (for example the empty directory of a failed download) is no
    // version, so it does not push a working version out of the kept
    // count.
    let texts: Vec<&str> = names
        .iter()
        .map(|name| {
            let counts: bool = version_child_counts(spec, &root.join(name));
            match name.to_str() {
                Some(text) if counts => text,
                _ => "\u{0}",
            }
        })
        .collect();
    Some(standings(versioned, &texts, active.as_version()))
}

/// Whether the child at `path` of a versioned installation of `spec` has
/// the form of a unit of the rule and, for a rule whose marker is an entry
/// in a child, that entry.
fn version_child_counts(spec: &ClearSpec, path: &Path) -> bool {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return false;
    };
    let form: bool = match spec.units {
        UnitForm::Directory | UnitForm::MavenArtifact | UnitForm::GroupedDirectory => {
            metadata.is_dir()
        }
        UnitForm::Any => metadata.is_dir() || metadata.is_file(),
        UnitForm::GemFile | UnitForm::ZipFile | UnitForm::RegularFile | UnitForm::FileSuffix(_) => {
            metadata.is_file()
        }
    };
    let marked: bool = match spec.marker {
        RootMarker::ChildHolds(name) => std::fs::symlink_metadata(path.join(name))
            .is_ok_and(|entry| entry.is_dir() || entry.is_file()),
        _ => true,
    };
    form && marked
}

/// Whether the rule of `spec` has the inspection mode only
/// ([`ClearSpec::eviction`] is false): no layout of it can permit a
/// removal, also with a fixture lifecycle state.
#[must_use]
pub const fn is_inspection_only(spec: &ClearSpec) -> bool {
    !spec.eviction
}

/// The mark of one unit of `xcode.device-support` among the units of its
/// platform folder. It is a report and gives no authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionMark {
    /// The unit has the highest version of its platform folder.
    Newest,
    /// The unit has a version lower than the highest one of its folder.
    OlderThanNewest,
    /// The name of the unit has no version.
    VersionUnknown,
}

/// The mark of each name of `names`, which are the version directories of
/// one platform folder of `xcode.device-support`, in their sequence. The
/// version of a name is its first part, between spaces, with only digits
/// and `.` ([`Version::first_numeric_part`]).
#[must_use]
pub fn device_support_marks(names: &[&str]) -> Vec<VersionMark> {
    let versions: Vec<Option<Version>> = names
        .iter()
        .map(|name| Version::first_numeric_part(name))
        .collect();
    let newest: Option<&Version> = versions.iter().flatten().max();
    versions
        .iter()
        .map(|version| match (version, newest) {
            (Some(version), Some(newest)) if version == newest => VersionMark::Newest,
            (Some(_), _) => VersionMark::OlderThanNewest,
            (None, _) => VersionMark::VersionUnknown,
        })
        .collect()
}

/// The largest number of roots of one rule after the expansion of the
/// components `*`. The expansion stops at this bound, and the report says
/// that it is not complete.
pub const MAX_EXPANDED_ROOTS: usize = 32;

/// The largest number of names of one directory that the expansion of a
/// component `*` reads.
pub const MAX_EXPANSION_ENTRIES: usize = 4_096;

/// The largest size of `~/.m2/settings.xml` that the rule reads.
pub const MAX_SETTINGS_BYTES: u64 = 256 * 1024;

/// What a child of a root must be to be a unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitForm {
    /// A directory or a regular file.
    Any,
    /// A directory. Each other child is skipped with `unsupported_layout`.
    Directory,
    /// A regular file whose name ends with `.gem`. Each other child is
    /// skipped with `unsupported_layout`.
    GemFile,
    /// A regular file whose name ends with `.zip`. Each other child is
    /// skipped with `unsupported_layout`.
    ZipFile,
    /// A regular file. A directory child is skipped with
    /// `unsupported_layout`.
    RegularFile,
    /// A regular file whose name ends with one of these suffixes, for
    /// example a package archive. Each other child is skipped with
    /// `unsupported_layout`.
    FileSuffix(&'static [&'static str]),
    /// An artifact directory of a Maven repository, at some depth below the
    /// root: a directory `GROUP/.../ARTIFACT` with a version directory
    /// `VERSION` that holds a file `ARTIFACT-*.pom` or `ARTIFACT-*.jar`
    /// ([`is_artifact_directory`]). The walk to the artifact directories is
    /// bounded; a group directory, and an entry that is in no artifact
    /// directory, is never a unit.
    MavenArtifact,
    GroupedDirectory,
}

/// The check of the origin of the content of a unit. A unit that the check
/// refuses, or whose evidence is missing or cannot be read, is skipped with
/// `protected_data`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitGuard {
    /// No check of the origin.
    None,
    /// Each `.jar` and `.pom` of each version directory of the artifact is
    /// attributed to a remote repository ([`version_is_downloaded`]).
    MavenDownloaded,
    /// The `.nupkg.metadata` of each version directory of the package
    /// names an `http` or `https` source ([`version_has_remote_source`]).
    NuGetRemoteSource,
    /// The unit is a directory with a regular file of this name, which its
    /// producer writes in each complete entry.
    RequiredFile(&'static str),
    /// The name of the unit starts with one of these prefixes.
    NamePrefix(&'static [&'static str]),
    NameIn(&'static [&'static str]),
    /// The name of the unit is this number of lowercase hexadecimal
    /// digits.
    HexName(usize),
    /// No installation of Playwright that a link of `.links` beside the
    /// unit names needs the browser build of the unit
    /// ([`playwright_claims`]).
    PlaywrightUnclaimed,
    /// No manifest of an Ollama store, and no revision of a repository of
    /// the Hugging Face hub cache, names the blob of the unit
    /// ([`model_blob_referenced`]).
    ModelBlobUnreferenced,
    /// The record `urls.txt` of the conda package cache names an `http` or
    /// `https` address of the archive of the unit
    /// ([`conda_archive_is_downloaded`]).
    CondaRemoteArchive,
}

/// The marker of a bound root: a cheap check that the directory is the
/// cache of the producer. A root with no marker is refused with
/// `clear_root_unmarked`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootMarker {
    /// No marker: the guard of each unit attributes its content.
    None,
    /// A directory of this name beside the root.
    Sibling(&'static str),
    /// Each directory of these names beside the root.
    SiblingsAll(&'static [&'static str]),
    /// A child directory of the root with one of these names.
    AnyChild(&'static [&'static str]),
    /// A child of the root whose name has this text.
    ChildNameContains(&'static str),
    /// A file `ID/VERSION/.nupkg.metadata` below the root.
    NuGetPackage,
    /// A regular file child of the root with one of these names.
    ChildFile(&'static [&'static str]),
    /// A directory beside the root with one of these names.
    SiblingAny(&'static [&'static str]),
    /// A child directory of the root that holds an entry of this name
    /// that is not a symbolic link.
    ChildHolds(&'static str),
    /// An entry of the root with one of these names, a regular file or a
    /// directory, not a symbolic link.
    AnyEntry(&'static [&'static str]),
    SiblingFile(&'static str),
}

/// The largest number of children of a root that the marker check reads.
const MAX_MARKER_ENTRIES: usize = 256;

/// Whether the root `root` has the marker `marker`.
#[must_use]
pub fn has_marker(marker: RootMarker, root: &Path) -> bool {
    let is_directory =
        |path: &Path| std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir());
    let is_entry = |path: &Path| {
        std::fs::symlink_metadata(path)
            .is_ok_and(|metadata| metadata.is_dir() || metadata.is_file())
    };
    let children = |path: &Path| -> Vec<std::fs::DirEntry> {
        std::fs::read_dir(path).map_or_else(
            |_| Vec::new(),
            |entries| {
                entries
                    .filter_map(Result::ok)
                    .take(MAX_MARKER_ENTRIES)
                    .collect()
            },
        )
    };
    match marker {
        RootMarker::None => true,
        RootMarker::Sibling(name) => root
            .parent()
            .is_some_and(|parent| is_directory(&parent.join(name))),
        RootMarker::SiblingsAll(names) => root
            .parent()
            .is_some_and(|parent| names.iter().all(|name| is_directory(&parent.join(name)))),
        RootMarker::AnyChild(names) => names.iter().any(|name| is_directory(&root.join(name))),
        RootMarker::ChildNameContains(text) => children(root).iter().any(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.contains(text))
        }),
        RootMarker::ChildFile(names) => names.iter().any(|name| {
            std::fs::symlink_metadata(root.join(name)).is_ok_and(|metadata| metadata.is_file())
        }),
        RootMarker::SiblingAny(names) => root
            .parent()
            .is_some_and(|parent| names.iter().any(|name| is_directory(&parent.join(name)))),
        RootMarker::NuGetPackage => children(root).iter().any(|package| {
            is_directory(&package.path())
                && children(&package.path()).iter().any(|version| {
                    std::fs::symlink_metadata(version.path().join(NUGET_METADATA))
                        .is_ok_and(|metadata| metadata.is_file())
                })
        }),
        RootMarker::ChildHolds(name) => children(root)
            .iter()
            .any(|child| is_directory(&child.path()) && is_entry(&child.path().join(name))),
        RootMarker::AnyEntry(names) => names.iter().any(|name| is_entry(&root.join(name))),
        RootMarker::SiblingFile(name) => root.parent().is_some_and(|parent| {
            std::fs::symlink_metadata(parent.join(name)).is_ok_and(|metadata| metadata.is_file())
        }),
    }
}

/// The record of the package cache of `NuGet` in each version directory.
pub const NUGET_METADATA: &str = ".nupkg.metadata";

/// Whether the guard `guard` refuses the unit at `unit`. Missing or
/// unreadable evidence refuses it.
#[must_use]
pub fn guard_refuses(guard: UnitGuard, unit: &Path) -> bool {
    let name: Option<&str> = unit.file_name().and_then(|name| name.to_str());
    let check: fn(&Path) -> bool = match guard {
        UnitGuard::None => return false,
        UnitGuard::MavenDownloaded => version_is_downloaded,
        UnitGuard::NuGetRemoteSource => version_has_remote_source,
        UnitGuard::RequiredFile(file) => {
            let is_directory: bool =
                std::fs::symlink_metadata(unit).is_ok_and(|metadata| metadata.is_dir());
            return !(is_directory
                && std::fs::symlink_metadata(unit.join(file))
                    .is_ok_and(|metadata| metadata.is_file()));
        }
        UnitGuard::NamePrefix(prefixes) => {
            return !name.is_some_and(|name| {
                prefixes
                    .iter()
                    .any(|prefix| name.len() > prefix.len() && name.starts_with(prefix))
            });
        }
        UnitGuard::NameIn(names) => {
            return !name.is_some_and(|name| names.contains(&name));
        }
        UnitGuard::HexName(length) => {
            return !name.is_some_and(|name| {
                name.len() == length
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            });
        }
        UnitGuard::PlaywrightUnclaimed => {
            let Some((name, root)) = name.zip(unit.parent()) else {
                return true;
            };
            // Only a complete browser build is a unit: another child, such
            // as the browser profile of a tool, is data of the user.
            return !is_playwright_build(unit, name)
                || playwright_claims(root).is_none_or(|claimed| claimed.contains(name));
        }
        UnitGuard::CondaRemoteArchive => {
            let Some((name, root)) = name.zip(unit.parent()) else {
                return true;
            };
            return !conda_archive_is_downloaded(root, name);
        }
        UnitGuard::ModelBlobUnreferenced => return model_blob_referenced(unit) != Some(false),
    };
    let Ok(entries) = std::fs::read_dir(unit) else {
        return true;
    };
    let mut count: usize = 0;
    for entry in entries {
        count = count.saturating_add(1);
        let Ok(entry) = entry else {
            return true;
        };
        if count > MAX_ARTIFACT_PROBE_ENTRIES {
            return true;
        }
        let path: PathBuf = entry.path();
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            return true;
        };
        if metadata.is_dir() && !check(&path) {
            return true;
        }
    }
    false
}

/// Whether the text of a small regular file at `path`, to
/// [`MAX_REMOTE_RECORD_BYTES`]. `None` when it is absent, is not a regular
/// file, is larger, or is not text.
fn small_text(path: &Path) -> Option<String> {
    let readable: bool = std::fs::symlink_metadata(path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.len() <= MAX_REMOTE_RECORD_BYTES);
    if !readable {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

/// Whether each `.jar` and each `.pom` of the Maven version directory
/// `version` is attributed to a remote repository. Maven Resolver writes
/// `_remote.repositories` with a line `FILE>REPOSITORY=` for each file that
/// it downloaded, and `FILE>=` for a file that `mvn install` put there. A
/// file with no line, a line with no repository, and a record that is
/// absent or cannot be read give `false`: a hand-copied file has no record,
/// and no download can give it again. A version directory with no `.jar`
/// and no `.pom` gives `true`.
#[must_use]
pub fn version_is_downloaded(version: &Path) -> bool {
    version_is_downloaded_within(version, MAX_ARTIFACT_PROBE_ENTRIES)
}

/// [`version_is_downloaded`] with the bound `limit` of the entries of the
/// directory. A directory with more entries gives `false`: the listing that
/// stops at the bound can miss a hand-copied file after it.
fn version_is_downloaded_within(version: &Path, limit: usize) -> bool {
    let Ok(entries) = std::fs::read_dir(version) else {
        return false;
    };
    let mut files: Vec<String> = Vec::new();
    let mut count: usize = 0;
    for entry in entries.take(limit.saturating_add(1)) {
        count = count.saturating_add(1);
        if count > limit {
            return false;
        }
        let Ok(entry) = entry else {
            return false;
        };
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return false;
        };
        let is_artifact: bool = Path::new(name)
            .extension()
            .is_some_and(|extension| extension == "jar" || extension == "pom");
        if is_artifact {
            files.push(name.to_owned());
        }
    }
    if files.is_empty() {
        return true;
    }
    let Some(record) = small_text(&version.join(REMOTE_RECORD)) else {
        return false;
    };
    let remote: Vec<&str> = record
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| {
            let (file, rest) = line.split_once('>')?;
            let (repository, _) = rest.split_once('=')?;
            (!repository.trim().is_empty()).then_some(file.trim())
        })
        .collect();
    files.iter().all(|file| remote.contains(&file.as_str()))
}

/// Whether the `.nupkg.metadata` of the `NuGet` version directory `version`
/// names a `source` that is an `http` or `https` URL. A record that is
/// absent, cannot be read, or names a local folder feed gives `false`: a
/// package of a local feed can exist nowhere else.
#[must_use]
pub fn version_has_remote_source(version: &Path) -> bool {
    let Some(text) = small_text(&version.join(NUGET_METADATA)) else {
        return false;
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return false;
    };
    value
        .get("source")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|source| {
            let lower: String = source.to_ascii_lowercase();
            lower.starts_with("https://") || lower.starts_with("http://")
        })
}

/// The largest number of links of `.links` that [`playwright_claims`]
/// reads.
const MAX_PLAYWRIGHT_LINKS: usize = 1_024;

/// The largest size of a link file of `.links`.
const MAX_PLAYWRIGHT_LINK_BYTES: u64 = 4 * 1024;

/// The largest size of a `browsers.json` that [`playwright_claims`] reads.
const MAX_BROWSERS_JSON_BYTES: u64 = 256 * 1024;

/// The browser build directories of the Playwright browser cache `root`
/// that an installation of Playwright needs, the way that Playwright
/// decides it before it removes a stale browser
/// (`docs/CLEANUP_RULES.md` section 12, "Clear rules").
///
/// Playwright writes one file in `root/.links` for each installation of
/// the package `playwright-core`; the file holds the path of the package.
/// The `browsers.json` of that package names a revision for each browser
/// and a revision for each platform override, and the build directory is
/// the browser name with each `-` replaced by `_`, then `-` and the
/// revision. Each name of each revision is claimed, so an override for
/// another platform keeps its build too. A link whose package has no
/// `browsers.json` claims nothing: Playwright removes such a link.
///
/// `None` when the claims are not known: `.links` is not a directory or
/// cannot be read completely, a link file is not a small regular file
/// with an absolute path, the path of a package is not on a local
/// filesystem, or a `browsers.json` cannot be read or has another form.
/// The caller then keeps each build.
#[must_use]
pub fn playwright_claims(root: &Path) -> Option<std::collections::BTreeSet<String>> {
    use crate::platform::volume::{Locality, MountTable};

    let links: PathBuf = root.join(".links");
    if !std::fs::symlink_metadata(&links).ok()?.is_dir() {
        return None;
    }
    let mounts: MountTable = MountTable::read().ok()?;
    let mut claimed: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut count: usize = 0;
    for entry in std::fs::read_dir(&links).ok()? {
        let entry = entry.ok()?;
        count = count.saturating_add(1);
        if count > MAX_PLAYWRIGHT_LINKS {
            return None;
        }
        let metadata = std::fs::symlink_metadata(entry.path()).ok()?;
        if !metadata.is_file() || metadata.len() > MAX_PLAYWRIGHT_LINK_BYTES {
            return None;
        }
        let text: String = std::fs::read_to_string(entry.path()).ok()?;
        let package: PathBuf = PathBuf::from(text.trim());
        if !package.is_absolute() || mounts.path_locality(&package) != Locality::Local {
            return None;
        }
        let file: PathBuf = package.join("browsers.json");
        let browsers = match std::fs::metadata(&file) {
            Ok(metadata) if metadata.is_file() && metadata.len() <= MAX_BROWSERS_JSON_BYTES => {
                std::fs::read(&file).ok()?
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            _ => return None,
        };
        claimed.extend(browser_directories(&browsers)?);
    }
    Some(claimed)
}

/// The names of the browsers whose builds Playwright downloads, with `-`
/// replaced by `_`, as in the name of a build directory.
pub const PLAYWRIGHT_BROWSER_NAMES: [&str; 9] = [
    "chromium",
    "chromium_headless_shell",
    "chromium_tip_of_tree",
    "chromium_tip_of_tree_headless_shell",
    "firefox",
    "firefox_beta",
    "webkit",
    "ffmpeg",
    "winldd",
];

/// Whether the directory `unit` with the name `name` is a complete browser
/// build of Playwright: the name is a browser name of
/// [`PLAYWRIGHT_BROWSER_NAMES`], `-`, and a revision of digits, and the
/// directory has the regular file `INSTALLATION_COMPLETE`, which Playwright
/// writes at the end of an install.
#[must_use]
pub fn is_playwright_build(unit: &Path, name: &str) -> bool {
    let named: bool = name.rsplit_once('-').is_some_and(|(browser, revision)| {
        PLAYWRIGHT_BROWSER_NAMES.contains(&browser)
            && !revision.is_empty()
            && revision.bytes().all(|byte| byte.is_ascii_digit())
    });
    named
        && std::fs::symlink_metadata(unit).is_ok_and(|metadata| metadata.is_dir())
        && std::fs::symlink_metadata(unit.join("INSTALLATION_COMPLETE"))
            .is_ok_and(|metadata| metadata.is_file())
}

/// The largest size of the record `urls.txt` of a conda package cache that
/// the rule reads.
const MAX_CONDA_URLS_BYTES: u64 = 8 * 1024 * 1024;

/// Whether the record `urls.txt` of the conda package cache `root` names an
/// `http` or `https` address whose last component is `name`: conda writes
/// the address of each archive that it downloads there. An archive with no
/// such line, for example one that `conda install ./PACKAGE.conda` copied
/// from a local file, can be the only copy, and stays. A record that is
/// absent, too large, or not text keeps each archive.
#[must_use]
pub fn conda_archive_is_downloaded(root: &Path, name: &str) -> bool {
    let path: PathBuf = root.join("urls.txt");
    let readable: bool = std::fs::symlink_metadata(&path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.len() <= MAX_CONDA_URLS_BYTES);
    if !readable {
        return false;
    }
    let Ok(text) = std::fs::read_to_string(&path) else {
        return false;
    };
    text.lines().map(str::trim).any(|line| {
        let lower: String = line.to_ascii_lowercase();
        (lower.starts_with("https://") || lower.starts_with("http://"))
            && line.rsplit_once('/').is_some_and(|(_, last)| last == name)
    })
}

/// The build directory names that the `browsers.json` text `bytes` names,
/// or `None` for another form.
fn browser_directories(bytes: &[u8]) -> Option<Vec<String>> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let mut names: Vec<String> = Vec::new();
    for browser in value.get("browsers")?.as_array()? {
        let prefix: String = browser.get("name")?.as_str()?.replace('-', "_");
        let mut revisions: Vec<&str> = vec![browser.get("revision")?.as_str()?];
        if let Some(overrides) = browser.get("revisionOverrides") {
            for revision in overrides.as_object()?.values() {
                revisions.push(revision.as_str()?);
            }
        }
        names.extend(
            revisions
                .into_iter()
                .map(|revision| format!("{prefix}-{revision}")),
        );
    }
    Some(names)
}

/// Whether a reference of its store names the blob file `unit`: a file of
/// the `blobs` directory of an Ollama store or of a repository of the
/// Hugging Face hub cache ([`crate::rules::models::referenced_blobs`]).
///
/// `None` when it is not known: the name of the file is not the name of a
/// complete blob of the store (a partial download has another name), the
/// store has the second manifest tree `manifests-v2` of a newer Ollama,
/// whose manifests are blobs that this build does not read, or the
/// references cannot be read completely.
#[must_use]
pub fn model_blob_referenced(unit: &Path) -> Option<bool> {
    use crate::rules::models::{is_hub_blob_name, is_ollama_blob_name, referenced_blobs};

    let name: &str = unit.file_name()?.to_str()?;
    let blobs: &Path = unit.parent()?;
    let store: &Path = blobs.parent()?;
    // The same test as [`referenced_blobs`]: a directory, not a link.
    let present = |entry: &str| {
        std::fs::symlink_metadata(store.join(entry)).is_ok_and(|metadata| metadata.is_dir())
    };
    let valid: bool = if present("manifests") {
        if std::fs::symlink_metadata(store.join("manifests-v2")).is_ok() {
            return None;
        }
        is_ollama_blob_name(name)
    } else {
        is_hub_blob_name(name)
    };
    if !valid {
        return None;
    }
    referenced_blobs(blobs)
        .ok()
        .map(|referenced| referenced.contains(std::ffi::OsStr::new(name)))
}

/// A configuration file of the producer that can name the root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootConfiguration {
    /// `localRepository` of `~/.m2/settings.xml`.
    MavenSettings,
}

/// The reviewed facts of one clear rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClearSpec {
    /// The rule identity.
    pub id: &'static str,
    /// The producer.
    pub producer: &'static str,
    /// What a configured location (`[[cleanup.caches.locations]]`) names.
    pub location: LocationForm,
    /// The one layout of the rule.
    pub layout: &'static str,
    /// The default roots, relative to the home directory. A component `*`
    /// stands for each directory at that place.
    pub roots: &'static [&'static str],
    /// A configuration file that can name the root in place of the
    /// defaults.
    pub configuration: Option<RootConfiguration>,
    /// The names of the children of a root that are never a unit.
    pub keep: &'static [&'static str],
    /// The file names that refuse a unit that has one at any depth.
    pub refuse_names: &'static [&'static str],
    /// What a child must be to be a unit.
    pub units: UnitForm,
    /// The check of the origin of the content of a unit.
    pub guard: UnitGuard,
    /// The marker that a bound root must have ([`has_marker`]).
    pub marker: RootMarker,
    /// The file names of the executables of the producer. A process of the
    /// user with one of them blocks the discovery and each step.
    pub processes: &'static [&'static str],
    /// The cost to make the data again.
    pub rebuild_cost: RebuildCost,
    /// The minimum age of a unit: the time since the newest change of the
    /// unit and of each object below it. One hour protects a download in
    /// progress; a rule for scratch files of a tool has a longer age.
    pub minimum_age: Nanoseconds,
    /// Whether the rule has the manual eviction. A rule without it has the
    /// inspection mode only, for example a cache whose units are Git
    /// clones, which the repository check refuses.
    pub eviction: bool,
    /// The data of the producer that the rule keeps, as a text for the
    /// user.
    pub kept: &'static str,
    /// The consequence of a removal, as a text for the user.
    pub regeneration: &'static str,
}

/// The executables of a Java build tool: the Gradle daemon and Maven run in
/// `java`, and the rule cannot tell them from another Java process.
const JAVA: &[&str] = &["java"];

/// The executables of the BEAM virtual machine, in which `mix` and `rebar3`
/// run.
const BEAM: &[&str] = &["beam.smp", "beam"];

/// The rule `cargo.registry-cache`.
pub const CARGO_REGISTRY: ClearSpec = ClearSpec {
    id: CARGO_REGISTRY_RULE_ID,
    producer: "cargo",
    location: LocationForm::Below(&["registry/cache", "registry/src"]),
    layout: "cargo-registry-v1",
    roots: &[".cargo/registry/cache", ".cargo/registry/src"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Any,
    guard: UnitGuard::None,
    marker: RootMarker::Sibling("index"),
    processes: &["cargo", "rustc", "rust-analyzer"],
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "`~/.cargo/registry/index`, `~/.cargo/git` (its checkouts can hold work), `~/.cargo/bin`, and the configuration and credentials of the Cargo home stay.",
    regeneration: "The next build downloads each removed crate archive again and extracts its source; it needs a registry that is still available, and `cargo build --offline` fails for a crate whose archive is gone.",
};

/// The rule `gradle.caches`.
pub const GRADLE_CACHES: ClearSpec = ClearSpec {
    id: GRADLE_CACHES_RULE_ID,
    producer: "gradle",
    location: LocationForm::Below(&["caches"]),
    layout: "gradle-user-caches-v1",
    roots: &[".gradle/caches"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Any,
    guard: UnitGuard::None,
    marker: RootMarker::AnyChild(&["modules-2"]),
    processes: JAVA,
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "`gradle.properties` (it can hold credentials), `init.d`, `wrapper/dists`, `jdks`, `daemon`, and `native` of `~/.gradle` stay.",
    regeneration: "The next build downloads each dependency again, runs each artifact transform again, and has an empty local build cache, so it runs each task.",
};

/// The rule `maven.repository`.
pub const MAVEN_REPOSITORY: ClearSpec = ClearSpec {
    id: MAVEN_REPOSITORY_RULE_ID,
    producer: "maven",
    location: LocationForm::Itself,
    layout: "maven-local-repository-v1",
    roots: &[".m2/repository"],
    configuration: Some(RootConfiguration::MavenSettings),
    keep: &[],
    refuse_names: &["maven-metadata-local.xml"],
    units: UnitForm::MavenArtifact,
    guard: UnitGuard::MavenDownloaded,
    marker: RootMarker::None,
    processes: JAVA,
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "`settings.xml`, `settings-security.xml`, `toolchains.xml`, and `extensions.xml` of `~/.m2` stay, and so does each artifact directory with a `.jar` or a `.pom` that no `_remote.repositories` record attributes to a remote repository, for example a local install or a hand-copied file.",
    regeneration: "The next build downloads each removed artifact again and needs a remote repository that still has it; an offline build fails for an artifact that is gone.",
};

/// The rule `rubygems.cache`.
pub const RUBYGEMS_CACHE: ClearSpec = ClearSpec {
    id: RUBYGEMS_CACHE_RULE_ID,
    producer: "rubygems",
    location: LocationForm::Below(&["cache"]),
    layout: "rubygems-gem-cache-v1",
    roots: &[
        ".gem/ruby/*/cache",
        ".local/share/gem/ruby/*/cache",
        ".rbenv/versions/*/lib/ruby/gems/*/cache",
        ".asdf/installs/ruby/*/lib/ruby/gems/*/cache",
        ".local/share/mise/installs/ruby/*/lib/ruby/gems/*/cache",
        "/opt/homebrew/lib/ruby/gems/*/cache",
        "/usr/local/lib/ruby/gems/*/cache",
    ],
    configuration: None,
    keep: &["bundler"],
    refuse_names: &[],
    units: UnitForm::GemFile,
    guard: UnitGuard::None,
    marker: RootMarker::Sibling("specifications"),
    processes: &["ruby"],
    rebuild_cost: RebuildCost::Low,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "The installed gems, `cache/bundler` (Bundler keeps a bare clone of each Git source there, which can hold commits that the remote no longer has), and each child of the cache that is not a `.gem` file stay.",
    regeneration: "`gem pristine` and `gem install` download a removed `.gem` file again; `bundle cache` without `--all-platforms` fails for a gem whose copy is gone. A gem that was installed from a local `.gem` file loses its only cached copy: `gem pristine` and `bundle cache` then fail for it.",
};

/// The rule `deno.remote`.
pub const DENO_REMOTE: ClearSpec = ClearSpec {
    id: DENO_REMOTE_RULE_ID,
    producer: "deno",
    location: LocationForm::Below(&["remote", "deps"]),
    layout: "deno-remote-v1",
    roots: &["Library/Caches/deno/remote", "Library/Caches/deno/deps"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Any,
    guard: UnitGuard::None,
    marker: RootMarker::AnyChild(&["https", "http"]),
    processes: &["deno"],
    rebuild_cost: RebuildCost::Low,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "`location_data` (the localStorage and Cache API data of each script), `deno_history.txt` (the REPL history), and each other entry of the Deno directory stay.",
    regeneration: "The next run downloads each removed remote module again and needs the server that still serves it; `--cached-only` fails for a module that is gone.",
};

/// The rule `deno.npm`.
pub const DENO_NPM: ClearSpec = ClearSpec {
    id: DENO_NPM_RULE_ID,
    producer: "deno",
    location: LocationForm::Below(&["npm"]),
    layout: "deno-npm-v1",
    roots: &["Library/Caches/deno/npm"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Any,
    guard: UnitGuard::None,
    marker: RootMarker::AnyChild(&["registry.npmjs.org"]),
    processes: &["deno"],
    rebuild_cost: RebuildCost::Low,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "`location_data`, `deno_history.txt`, and each other entry of the Deno directory stay.",
    regeneration: "The next run downloads each removed npm package again and needs a registry that is still available.",
};

/// The rule `deno.gen`.
pub const DENO_GEN: ClearSpec = ClearSpec {
    id: DENO_GEN_RULE_ID,
    producer: "deno",
    location: LocationForm::Below(&["gen"]),
    layout: "deno-gen-v1",
    roots: &["Library/Caches/deno/gen"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Any,
    guard: UnitGuard::None,
    marker: RootMarker::AnyChild(&["file", "https", "http"]),
    processes: &["deno"],
    rebuild_cost: RebuildCost::Low,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "`location_data`, `deno_history.txt`, and each other entry of the Deno directory stay.",
    regeneration: "The next run transpiles and type-checks each module again.",
};

/// The rule `nuget.packages`.
pub const NUGET_PACKAGES: ClearSpec = ClearSpec {
    id: NUGET_PACKAGES_RULE_ID,
    producer: "nuget",
    location: LocationForm::Itself,
    layout: "nuget-global-packages-v1",
    roots: &[".nuget/packages"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Any,
    guard: UnitGuard::NuGetRemoteSource,
    marker: RootMarker::NuGetPackage,
    processes: &["dotnet"],
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "`NuGet.Config` and the other folders of `~/.nuget` stay, and so does each package with a version whose `.nupkg.metadata` names no `http` or `https` source, for example a package from a local folder feed.",
    regeneration: "The next `dotnet restore` downloads each removed package again and needs a feed that still has it.",
};

/// The rule `nuget.http-cache`.
pub const NUGET_HTTP_CACHE: ClearSpec = ClearSpec {
    id: NUGET_HTTP_CACHE_RULE_ID,
    producer: "nuget",
    location: LocationForm::Itself,
    layout: "nuget-http-cache-v1",
    roots: &[
        ".local/share/NuGet/http-cache",
        ".local/share/NuGet/v3-cache",
    ],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Any,
    guard: UnitGuard::None,
    marker: RootMarker::ChildNameContains("$"),
    processes: &["dotnet"],
    rebuild_cost: RebuildCost::Low,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "The global packages and the other folders of `~/.local/share/NuGet` stay.",
    regeneration: "The next restore asks each feed again for the removed responses.",
};

/// The rule `swiftpm.cache`.
pub const SWIFTPM_CACHE: ClearSpec = ClearSpec {
    id: SWIFTPM_CACHE_RULE_ID,
    producer: "swiftpm",
    location: LocationForm::NotAccepted,
    layout: "swiftpm-shared-cache-v1",
    roots: &["Library/Caches/org.swift.swiftpm"],
    configuration: None,
    keep: &["artifacts", "prebuilts"],
    refuse_names: &[],
    units: UnitForm::Any,
    guard: UnitGuard::None,
    marker: RootMarker::AnyChild(&["repositories", "manifests"]),
    processes: &[
        "swift-build",
        "swift-package",
        "swift-frontend",
        "xcodebuild",
        "Xcode",
    ],
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "`artifacts` and `prebuilts` stay. `repositories` is a unit only when each repository in it is a bare clone directly in it that the pin-less mirror check accepts; any other repository in it refuses the unit.",
    regeneration: "The next package resolution downloads each removed manifest and registry archive again.",
};

/// The rule `zig.global-cache`.
pub const ZIG_GLOBAL_CACHE: ClearSpec = ClearSpec {
    id: ZIG_GLOBAL_CACHE_RULE_ID,
    producer: "zig",
    location: LocationForm::Itself,
    layout: "zig-global-cache-v1",
    roots: &[".cache/zig"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Any,
    guard: UnitGuard::None,
    marker: RootMarker::AnyChild(&["h", "o", "z"]),
    processes: &["zig", "zls"],
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "The Zig installation and each project-local `.zig-cache` stay.",
    regeneration: "The next build compiles each removed artifact again and downloads each removed package again from the URL of its `build.zig.zon`.",
};

/// The rule `hex.packages`.
pub const HEX_PACKAGES: ClearSpec = ClearSpec {
    id: HEX_PACKAGES_RULE_ID,
    producer: "hex",
    location: LocationForm::Below(&["packages"]),
    layout: "hex-packages-v1",
    roots: &[".hex/packages"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Any,
    guard: UnitGuard::None,
    marker: RootMarker::AnyChild(&["hexpm"]),
    processes: BEAM,
    rebuild_cost: RebuildCost::Low,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "`hex.config` (it holds the API key of the user) and the registry cache of `~/.hex` stay.",
    regeneration: "The next `mix deps.get` downloads each removed package tarball again; `HEX_OFFLINE` cannot use a tarball that is gone.",
};

/// The rule `rebar3.hex`.
pub const REBAR3_HEX: ClearSpec = ClearSpec {
    id: REBAR3_HEX_RULE_ID,
    producer: "rebar3",
    location: LocationForm::Below(&["hex"]),
    layout: "rebar3-hex-v1",
    roots: &[".cache/rebar3/hex"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Any,
    guard: UnitGuard::None,
    marker: RootMarker::AnyChild(&["hexpm"]),
    processes: BEAM,
    rebuild_cost: RebuildCost::Low,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "`bin` and `vsns` (the rebar3 of `rebar3 local install`) and the global plugins of `~/.cache/rebar3` stay.",
    regeneration: "The next `rebar3 get-deps` downloads the package index and each removed tarball again.",
};

/// The rule `bun.cache`.
pub const BUN_CACHE: ClearSpec = ClearSpec {
    id: BUN_CACHE_RULE_ID,
    producer: "bun",
    location: LocationForm::Itself,
    layout: "bun-install-cache-v1",
    roots: &[".bun/install/cache"],
    configuration: None,
    keep: &["links"],
    refuse_names: &[],
    units: UnitForm::Any,
    guard: UnitGuard::None,
    marker: RootMarker::ChildNameContains("@"),
    processes: &["bun"],
    rebuild_cost: RebuildCost::Low,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "`links` (the global link store), the global packages of `~/.bun/install/global`, and the Bun executable stay.",
    regeneration: "The next `bun install` downloads each removed package again and needs a registry that is still available.",
};

/// The rule `yarn.berry-cache`: the `cache` folder of the global folder of
/// Yarn 2 and later. A project that uses `enableGlobalCache: false` has its
/// own `.yarn/cache`, which this root does not hold.
pub const YARN_BERRY_CACHE: ClearSpec = ClearSpec {
    id: YARN_BERRY_CACHE_RULE_ID,
    producer: "yarn",
    location: LocationForm::Below(&["cache"]),
    layout: "yarn-berry-global-cache-v1",
    roots: &[".yarn/berry/cache"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::ZipFile,
    guard: UnitGuard::None,
    marker: RootMarker::SiblingsAll(&["index", "metadata"]),
    processes: &["yarn", "node"],
    rebuild_cost: RebuildCost::Low,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "The folders `index` and `metadata` of the global folder, the `cache` folder of each project (`.yarn/cache`), the Plug'n'Play files of a project, and each entry of the cache that is not a regular `.zip` file stay.",
    regeneration: "The next `yarn install` downloads each removed archive again and needs a registry that is still available. A project with Plug'n'Play reads these archives at run time, so it fails until `yarn install` has run.",
};

/// The executables of Python: a tool of this family runs as a script of
/// the interpreter, whose file name has the version (`python3.12`), or is
/// `Python` in a framework build.
const PYTHON: &[&str] = &["python*", "Python"];

/// The rule `npm.npx-cache` (backlog task `RULE-06`): the installs of
/// `npm exec` and `npx` in the npm cache.
pub const NPM_NPX_CACHE: ClearSpec = ClearSpec {
    id: NPM_NPX_CACHE_RULE_ID,
    producer: "npm",
    location: LocationForm::NotAccepted,
    layout: "npm-npx-cache-v1",
    roots: &[".npm/_npx"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Any,
    guard: UnitGuard::RequiredFile("package.json"),
    marker: RootMarker::Sibling("_cacache"),
    processes: &["node", "npm", "npx"],
    rebuild_cost: RebuildCost::Low,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "The content cache `_cacache`, the logs `_logs`, and each other entry of `~/.npm` stay; `~/.npmrc` is outside the cache.",
    regeneration: "The next `npx` or `npm exec` of a removed package installs it again and needs a registry that is still available; `--offline` fails for it.",
};

/// The rule `playwright.browsers`: the browser builds that Playwright
/// downloads. A build that an installation of Playwright needs stays.
pub const PLAYWRIGHT_BROWSERS: ClearSpec = ClearSpec {
    id: PLAYWRIGHT_BROWSERS_RULE_ID,
    producer: "playwright",
    location: LocationForm::NotAccepted,
    layout: "playwright-browser-build-v1",
    roots: &["Library/Caches/ms-playwright"],
    configuration: None,
    keep: &[".links", "__dirlock"],
    refuse_names: &[],
    units: UnitForm::Any,
    guard: UnitGuard::PlaywrightUnclaimed,
    marker: RootMarker::AnyChild(&[".links"]),
    processes: &["node"],
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "`.links` (the record of each installation of Playwright), the lock `__dirlock`, each child that is not a complete browser build (for example the browser profile of a tool), and each build that the `browsers.json` of an installation that `.links` names needs stay.",
    regeneration: "A build that no installation needs is one that Playwright itself removes at its next install. An installation that a link does not name, for example a copy of a project that moved, must run `npx playwright install` again, which downloads the browsers.",
};

/// The rule `node-gyp.headers`: the headers and libraries of each Node.js
/// version that node-gyp downloads.
pub const NODE_GYP_HEADERS: ClearSpec = ClearSpec {
    id: NODE_GYP_HEADERS_RULE_ID,
    producer: "node-gyp",
    location: LocationForm::NotAccepted,
    layout: "node-gyp-devdir-v1",
    roots: &["Library/Caches/node-gyp"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Any,
    guard: UnitGuard::RequiredFile("installVersion"),
    marker: RootMarker::None,
    processes: &["node", "node-gyp"],
    rebuild_cost: RebuildCost::Low,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "Each entry of the directory with no file `installVersion` stays.",
    regeneration: "The next build of a native module for a removed version downloads its headers again and needs the release server.",
};

/// The rule `electron.download-cache`: the archives that `@electron/get`
/// downloads.
pub const ELECTRON_DOWNLOADS: ClearSpec = ClearSpec {
    id: ELECTRON_DOWNLOADS_RULE_ID,
    producer: "electron",
    location: LocationForm::NotAccepted,
    layout: "electron-get-cache-v1",
    roots: &["Library/Caches/electron"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Any,
    guard: UnitGuard::HexName(64),
    marker: RootMarker::None,
    processes: &["node"],
    rebuild_cost: RebuildCost::Low,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "Each entry whose name is not the 64 hexadecimal digits of a download address stays.",
    regeneration: "The next install of Electron or of a package tool downloads each removed archive again and needs the release server or a mirror.",
};

/// The rule `firebase.emulators`: the emulator files that the Firebase CLI
/// downloads.
pub const FIREBASE_EMULATORS: ClearSpec = ClearSpec {
    id: FIREBASE_EMULATORS_RULE_ID,
    producer: "firebase-tools",
    location: LocationForm::NotAccepted,
    layout: "firebase-emulators-v1",
    roots: &[".cache/firebase/emulators"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Any,
    guard: UnitGuard::NamePrefix(&[
        "firebase-database-emulator-",
        "cloud-firestore-emulator-",
        "cloud-storage-rules-runtime-",
        "pubsub-emulator-",
        "dataconnect-emulator-",
        "ui-",
    ]),
    marker: RootMarker::None,
    processes: &["java", "node", "firebase"],
    rebuild_cost: RebuildCost::Low,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "Each entry whose name is not the name of an emulator download stays. The data that an emulator exports goes to the directory that a person names, not to this cache.",
    regeneration: "The next start of an emulator downloads its file again and needs a network.",
};

/// The rule `corepack.cache`: the versions of the package managers that
/// Corepack downloads.
pub const COREPACK_CACHE: ClearSpec = ClearSpec {
    id: COREPACK_CACHE_RULE_ID,
    producer: "corepack",
    location: LocationForm::NotAccepted,
    layout: "corepack-install-v1",
    roots: &[".cache/node/corepack/v1/*"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Any,
    guard: UnitGuard::RequiredFile(".corepack"),
    marker: RootMarker::None,
    processes: &["node", "corepack", "pnpm", "yarn"],
    rebuild_cost: RebuildCost::Low,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "`lastKnownGood.json` (the default version of each package manager) is outside the roots, and each entry with no file `.corepack` stays.",
    regeneration: "The next command of a project whose `packageManager` names a removed version downloads that version again and needs the registry; a host with no network cannot run it.",
};

/// The rule `poetry.artifacts` (backlog task `RULE-07`): the distributions
/// that Poetry downloads.
pub const POETRY_ARTIFACTS: ClearSpec = ClearSpec {
    id: POETRY_ARTIFACTS_RULE_ID,
    producer: "poetry",
    location: LocationForm::NotAccepted,
    layout: "poetry-artifacts-v1",
    roots: &["Library/Caches/pypoetry/artifacts"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Any,
    guard: UnitGuard::None,
    marker: RootMarker::Sibling("cache"),
    processes: PYTHON,
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "The environments of `virtualenvs` and the repository cache `cache` are outside the root; the configuration and the credentials of Poetry are in another folder.",
    regeneration: "The next `poetry install` or `poetry lock` downloads each removed distribution again and needs the package index.",
};

/// The rule `conda.package-archives`: the downloaded package archives of
/// a conda package cache. The extracted package directories stay: an
/// environment can link their files.
pub const CONDA_PACKAGE_ARCHIVES: ClearSpec = ClearSpec {
    id: CONDA_PACKAGE_ARCHIVES_RULE_ID,
    producer: "conda",
    location: LocationForm::NotAccepted,
    layout: "conda-package-archive-v1",
    roots: &[
        "miniconda3/pkgs",
        "miniforge3/pkgs",
        "mambaforge/pkgs",
        "anaconda3/pkgs",
        "micromamba/pkgs",
        ".conda/pkgs",
    ],
    configuration: None,
    keep: &["urls.txt", "urls", "cache"],
    refuse_names: &[],
    units: UnitForm::FileSuffix(&[".conda", ".tar.bz2"]),
    guard: UnitGuard::CondaRemoteArchive,
    marker: RootMarker::ChildFile(&["urls.txt"]),
    processes: &["conda", "mamba", "micromamba", "python*", "Python"],
    rebuild_cost: RebuildCost::Low,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "The extracted package directories (an environment can link their files with hard links or symbolic links), each archive that `urls.txt` does not name with an `http` or `https` address (a local file can be its only copy), the record `urls.txt`, `urls`, the index cache `cache`, and the environments stay.",
    regeneration: "The next install of a removed package downloads its archive again and needs the channel; an offline install fails for it. The environments keep their files.",
};

/// The rule `pyenv.download-cache`: the source archives of the Python
/// versions that pyenv builds.
pub const PYENV_DOWNLOADS: ClearSpec = ClearSpec {
    id: PYENV_DOWNLOADS_RULE_ID,
    producer: "pyenv",
    location: LocationForm::NotAccepted,
    layout: "pyenv-download-cache-v1",
    roots: &[".pyenv/cache"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::RegularFile,
    guard: UnitGuard::None,
    marker: RootMarker::Sibling("versions"),
    processes: &["pyenv", "python-build"],
    rebuild_cost: RebuildCost::Low,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "The installed versions of `~/.pyenv/versions` are outside the root.",
    regeneration: "The next `pyenv install` of a removed version downloads its source archive again.",
};

/// The rule `pre-commit.repositories`: the hook repositories of the store
/// of pre-commit. Each one is a Git clone, so the repository check refuses
/// each unit, and the rule has the inspection only.
pub const PRE_COMMIT_REPOSITORIES: ClearSpec = ClearSpec {
    id: PRE_COMMIT_REPOSITORIES_RULE_ID,
    producer: "pre-commit",
    location: LocationForm::NotAccepted,
    layout: "pre-commit-store-v1",
    roots: &[".cache/pre-commit"],
    configuration: None,
    keep: &["db.db", "README", ".lock"],
    refuse_names: &[],
    units: UnitForm::Any,
    guard: UnitGuard::NamePrefix(&["repo"]),
    marker: RootMarker::ChildFile(&["db.db", "README"]),
    processes: &["pre-commit", "python*", "Python"],
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: false,
    kept: "The database `db.db`, `README`, and the lock stay. Each hook repository is a Git clone, which the repository check refuses, so this rule removes nothing; `pre-commit gc` removes the repositories that no configuration uses.",
    regeneration: "The next run of a hook clones its repository again and installs its environment again.",
};

/// The rule `claude-code.scratch` (backlog task `RULE-18`): the debug
/// logs, shell snapshots, and paste contents of Claude Code that are older
/// than seven days.
pub const CLAUDE_CODE_SCRATCH: ClearSpec = ClearSpec {
    id: CLAUDE_CODE_SCRATCH_RULE_ID,
    producer: "claude-code",
    location: LocationForm::NotAccepted,
    layout: "claude-code-scratch-v1",
    roots: &[
        ".claude/debug",
        ".claude/shell-snapshots",
        ".claude/paste-cache",
    ],
    configuration: None,
    keep: &["latest"],
    refuse_names: &[],
    units: UnitForm::RegularFile,
    guard: UnitGuard::None,
    marker: RootMarker::Sibling("projects"),
    // Claude Code runs during the work of the user, so a running process
    // does not block the units: the minimum age of seven days and the use
    // check protect the files of a session that runs.
    processes: &[],
    rebuild_cost: RebuildCost::Low,
    minimum_age: QUIET_WEEK,
    eviction: true,
    kept: "The transcripts and the memory of `projects`, `settings.json`, `CLAUDE.md`, `.credentials.json`, `plans`, `file-history`, and each other entry of `~/.claude` are outside the roots; the link `debug/latest` and each directory in a root stay.",
    regeneration: "Nothing is made again: a removed debug log or paste content is lost, and a removed shell snapshot is written again at the next start of a session. Claude Code removes these files itself after `cleanupPeriodDays` (30 days by default).",
};

/// The rule `models.unreferenced-blobs` (backlog task `RULE-17`): the
/// blobs of a local model store that no manifest or revision names.
pub const MODEL_UNREFERENCED_BLOBS: ClearSpec = ClearSpec {
    id: MODEL_UNREFERENCED_BLOBS_RULE_ID,
    producer: "model-store",
    location: LocationForm::NotAccepted,
    layout: "model-unreferenced-blob-v1",
    roots: &[".ollama/models/blobs", ".cache/huggingface/hub/*/blobs"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::RegularFile,
    guard: UnitGuard::ModelBlobUnreferenced,
    marker: RootMarker::SiblingAny(&["manifests", "snapshots"]),
    processes: &["ollama", "Ollama"],
    rebuild_cost: RebuildCost::High,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "Each blob that a manifest of the Ollama store or a revision of the repository names, each partial download, and each link to the shared blob store of the hub cache stay; a store with the manifest tree `manifests-v2` keeps each blob.",
    regeneration: "A blob that no manifest or revision names is not used by a model. A model is large and slow to download again: a person who adds a manifest or a revision by hand later needs the blob again from its registry.",
};

/// The executables of Xcode: the names of
/// [`crate::rules::xcode::XCODE_PRODUCER_EXECUTABLES`], which the rules of
/// the Xcode family take as their process evidence.
const XCODE: &[&str] = &[
    "Xcode",
    "xcodebuild",
    "XCBBuildService",
    "SWBBuildService",
    "swift-build",
    "SourceKitService",
    "sourcekit-lsp",
    "xctest",
    "XCTRunner",
];

/// [`XCODE`] and the debugger, which reads the symbols of a device support
/// folder.
const XCODE_DEBUGGER: &[&str] = &[
    "Xcode",
    "xcodebuild",
    "XCBBuildService",
    "SWBBuildService",
    "swift-build",
    "SourceKitService",
    "sourcekit-lsp",
    "xctest",
    "XCTRunner",
    "lldb",
    "lldb-rpc-server",
    "debugserver",
];

/// [`XCODE`] and the compilers, which read and write the module cache and
/// the compilation cache.
const XCODE_COMPILERS: &[&str] = &[
    "Xcode",
    "xcodebuild",
    "XCBBuildService",
    "SWBBuildService",
    "swift-build",
    "SourceKitService",
    "sourcekit-lsp",
    "xctest",
    "XCTRunner",
    "swift-frontend",
    "swiftc",
    "clang",
];

/// [`XCODE`] and the processes of the simulator and of the previews.
const XCODE_SIMULATOR: &[&str] = &[
    "Xcode",
    "xcodebuild",
    "XCBBuildService",
    "SWBBuildService",
    "swift-build",
    "SourceKitService",
    "sourcekit-lsp",
    "xctest",
    "XCTRunner",
    "Simulator",
    "launchd_sim",
    // The executable name of the simulator service of the user.
    "com.apple.CoreSimulator.CoreSimulatorService",
    "XCPreviewAgent",
    "ibtoold",
];

/// The executables of the `JetBrains` IDEs, as the file names in
/// `Contents/MacOS` of each application.
const JETBRAINS: &[&str] = &[
    "idea",
    "pycharm",
    "webstorm",
    "goland",
    "clion",
    "rider",
    "rubymine",
    "phpstorm",
    "datagrip",
    "dataspell",
    "rustrover",
    "aqua",
    "studio",
];

/// The rule `gradle.wrapper-dists`.
pub const GRADLE_WRAPPER_DISTS: ClearSpec = ClearSpec {
    id: GRADLE_WRAPPER_DISTS_RULE_ID,
    producer: "gradle",
    location: LocationForm::NotAccepted,
    layout: "gradle-wrapper-dists-v1",
    roots: &[".gradle/wrapper/dists"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Directory,
    guard: UnitGuard::None,
    marker: RootMarker::ChildNameContains("gradle-"),
    processes: JAVA,
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "The two newest distributions of each type (`-bin` and `-all`), each directory whose name has no version, and the other folders of `~/.gradle` stay.",
    regeneration: "A project whose wrapper names a removed distribution downloads it again at its next build and needs the server of the distribution.",
};

/// The rule `android.ndk`.
pub const ANDROID_NDK: ClearSpec = ClearSpec {
    id: ANDROID_NDK_RULE_ID,
    producer: "android-sdk",
    location: LocationForm::NotAccepted,
    layout: "android-ndk-versions-v1",
    roots: &["Library/Android/sdk/ndk"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Directory,
    guard: UnitGuard::None,
    marker: RootMarker::ChildHolds("source.properties"),
    processes: &["java", "studio", "adb"],
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "The newest NDK version, each directory whose name has no version, and the other packages of the SDK stay.",
    regeneration: "A project whose `ndkVersion` names a removed version downloads it again through the SDK manager at its next build.",
};

/// The rule `jetbrains.caches`.
pub const JETBRAINS_CACHES: ClearSpec = ClearSpec {
    id: JETBRAINS_CACHES_RULE_ID,
    producer: "jetbrains",
    location: LocationForm::NotAccepted,
    layout: "jetbrains-version-caches-v1",
    roots: &["Library/Caches/JetBrains"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Directory,
    guard: UnitGuard::None,
    marker: RootMarker::ChildHolds("caches"),
    processes: JETBRAINS,
    rebuild_cost: RebuildCost::Low,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "The cache directory of the newest version of each IDE, each directory whose name has no version, and the settings of each version in `~/Library/Application Support/JetBrains` stay.",
    regeneration: "An older IDE version that starts again makes its caches and indexes again, which takes some minutes.",
};

/// The rule `claude-code.versions`.
pub const CLAUDE_CODE_VERSIONS: ClearSpec = ClearSpec {
    id: CLAUDE_CODE_VERSIONS_RULE_ID,
    producer: "claude-code",
    location: LocationForm::NotAccepted,
    layout: "claude-code-versions-v1",
    roots: &[".local/share/claude/versions"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Any,
    guard: UnitGuard::None,
    // The version form of each unit attributes it.
    marker: RootMarker::None,
    // A native version runs with its version as its file name, so this
    // name finds only a `claude` of another kind of install; the use check
    // protects the running version.
    processes: &["claude"],
    rebuild_cost: RebuildCost::Low,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "The version that `~/.local/bin/claude` names, the newest version, and each entry whose name has no version stay.",
    regeneration: "The updater downloads a version again only when it installs it; a removed old version is not needed by the active one.",
};

/// The rule `xcode.device-support`.
pub const XCODE_DEVICE_SUPPORT: ClearSpec = ClearSpec {
    id: XCODE_DEVICE_SUPPORT_RULE_ID,
    producer: "xcode",
    location: LocationForm::NotAccepted,
    layout: "xcode-device-support-v1",
    roots: &[
        "Library/Developer/Xcode/iOS DeviceSupport",
        "Library/Developer/Xcode/watchOS DeviceSupport",
        "Library/Developer/Xcode/tvOS DeviceSupport",
        "Library/Developer/Xcode/visionOS DeviceSupport",
        "Library/Developer/Xcode/macOS DeviceSupport",
    ],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Directory,
    guard: UnitGuard::None,
    marker: RootMarker::ChildHolds("Symbols"),
    processes: XCODE_DEBUGGER,
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "The platform folders and each child of a platform folder that is not a directory stay.",
    regeneration: "When a device of a removed OS version connects for development again, Xcode copies its symbols again, which takes some minutes; debugging and symbolication on that version wait for the copy.",
};

/// The rule `xcode.cache`.
pub const XCODE_CACHE: ClearSpec = ClearSpec {
    id: XCODE_CACHE_RULE_ID,
    producer: "xcode",
    location: LocationForm::NotAccepted,
    layout: "xcode-cache-v1",
    roots: &["Library/Caches/com.apple.dt.Xcode"],
    configuration: None,
    keep: &["Cache.db", "Cache.db-shm", "Cache.db-wal"],
    refuse_names: &[],
    units: UnitForm::Directory,
    guard: UnitGuard::None,
    marker: RootMarker::AnyEntry(&["Cache.db", "fsCachedData"]),
    processes: XCODE,
    rebuild_cost: RebuildCost::Low,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "The files of the URL cache database (`Cache.db`, `Cache.db-shm`, `Cache.db-wal`) and each child that is not a directory stay.",
    regeneration: "Xcode downloads a removed cache entry again when it needs it.",
};

/// The rule `xcode.module-cache`.
pub const XCODE_MODULE_CACHE: ClearSpec = ClearSpec {
    id: XCODE_MODULE_CACHE_RULE_ID,
    producer: "xcode",
    location: LocationForm::NotAccepted,
    layout: "xcode-module-cache-v1",
    roots: &["Library/Developer/Xcode/DerivedData/ModuleCache.noindex"],
    configuration: None,
    // The marker stays, so a cleared root keeps its marker.
    keep: &["Session.modulevalidation"],
    refuse_names: &[],
    units: UnitForm::Any,
    guard: UnitGuard::None,
    marker: RootMarker::AnyEntry(&["Session.modulevalidation"]),
    processes: XCODE_COMPILERS,
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "`Session.modulevalidation`, the project directories, and the other shared entries of the DerivedData root stay.",
    regeneration: "The next build of each project compiles its Clang and Swift modules again, so it takes longer.",
};

/// The rule `xcode.compilation-cache`.
pub const XCODE_COMPILATION_CACHE: ClearSpec = ClearSpec {
    id: XCODE_COMPILATION_CACHE_RULE_ID,
    producer: "xcode",
    location: LocationForm::NotAccepted,
    layout: "xcode-compilation-cache-v1",
    roots: &["Library/Developer/Xcode/DerivedData/CompilationCache.noindex"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Any,
    guard: UnitGuard::None,
    marker: RootMarker::Sibling("ModuleCache.noindex"),
    processes: XCODE_COMPILERS,
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "The project directories and the other shared entries of the DerivedData root stay.",
    regeneration: "The next build of each project compiles again the outputs that the cache held, so it takes longer.",
};

/// The rule `xcode.preview-support`.
pub const XCODE_PREVIEW_SUPPORT: ClearSpec = ClearSpec {
    id: XCODE_PREVIEW_SUPPORT_RULE_ID,
    producer: "xcode",
    location: LocationForm::NotAccepted,
    layout: "xcode-preview-devices-v1",
    roots: &[
        "Library/Developer/Xcode/UserData/Previews/Simulator Devices",
        "Library/Developer/Xcode/UserData/IB Support/Simulator Devices",
    ],
    configuration: None,
    keep: &["device_set.plist"],
    refuse_names: &[],
    units: UnitForm::Directory,
    guard: UnitGuard::None,
    marker: RootMarker::ChildHolds("device.plist"),
    processes: XCODE_SIMULATOR,
    rebuild_cost: RebuildCost::Low,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "`device_set.plist` and each child that is not a directory stay; the simulator devices of the user in `~/Library/Developer/CoreSimulator/Devices` are outside the roots.",
    regeneration: "Xcode makes a preview device again for the next preview, so the first preview takes longer. Data that a preview stored in its device is lost.",
};

/// The rule `xcode.documentation-cache`.
pub const XCODE_DOCUMENTATION_CACHE: ClearSpec = ClearSpec {
    id: XCODE_DOCUMENTATION_CACHE_RULE_ID,
    producer: "xcode",
    location: LocationForm::NotAccepted,
    layout: "xcode-documentation-cache-v1",
    roots: &["Library/Developer/Xcode/DocumentationCache"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Any,
    guard: UnitGuard::None,
    marker: RootMarker::Sibling("UserData"),
    processes: XCODE,
    rebuild_cost: RebuildCost::Low,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "The other folders of `~/Library/Developer/Xcode` stay.",
    regeneration: "Xcode downloads the documentation again when a person opens it.",
};

/// The rule `simulator.caches`.
pub const SIMULATOR_CACHES: ClearSpec = ClearSpec {
    id: SIMULATOR_CACHES_RULE_ID,
    producer: "coresimulator",
    location: LocationForm::NotAccepted,
    layout: "coresimulator-caches-v1",
    roots: &["Library/Developer/CoreSimulator/Caches"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Any,
    guard: UnitGuard::None,
    marker: RootMarker::Sibling("Devices"),
    processes: XCODE_SIMULATOR,
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "The simulator devices and the runtimes stay.",
    regeneration: "The next boot of a simulator of each runtime makes its shared cache again, which takes some minutes.",
};

/// The inspection `xcode.archives`. It has no removal mode: an archive
/// holds the dSYM files of a build that was given to users, and no build
/// makes the same archive again.
pub const XCODE_ARCHIVES: ClearSpec = ClearSpec {
    id: XCODE_ARCHIVES_RULE_ID,
    producer: "xcode",
    location: LocationForm::NotAccepted,
    layout: "xcode-archives-v1",
    roots: &["Library/Developer/Xcode/Archives"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Directory,
    guard: UnitGuard::None,
    marker: RootMarker::Sibling("UserData"),
    processes: XCODE,
    rebuild_cost: RebuildCost::High,
    minimum_age: QUIET_HOUR,
    eviction: false,
    kept: "Each archive stays: the rule has the inspection mode only and no removal mode.",
    regeneration: "No build makes an archive again: it holds the dSYM files of a build that was given to users.",
};

const ANDROID_TOOLS: &[&str] = &["java", "studio"];

pub const GRADLE_JDKS: ClearSpec = ClearSpec {
    id: GRADLE_JDKS_RULE_ID,
    producer: "gradle",
    location: LocationForm::NotAccepted,
    layout: "gradle-jdks-v1",
    roots: &[".gradle/jdks"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Directory,
    guard: UnitGuard::RequiredFile("provisioned.ok"),
    marker: RootMarker::None,
    processes: ANDROID_TOOLS,
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "Each JDK directory with no file `provisioned.ok`, the lock files of the root, and the other folders of `~/.gradle` stay.",
    regeneration: "A build whose toolchain needs a removed JDK downloads it again from a toolchain repository; with no repository or no network the build fails.",
};

pub const ANDROID_BUILD_CACHE: ClearSpec = ClearSpec {
    id: ANDROID_BUILD_CACHE_RULE_ID,
    producer: "android-gradle-plugin",
    location: LocationForm::NotAccepted,
    layout: "android-build-cache-v1",
    roots: &[".android/build-cache"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Directory,
    guard: UnitGuard::RequiredFile("inputs"),
    marker: RootMarker::None,
    processes: ANDROID_TOOLS,
    rebuild_cost: RebuildCost::Low,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "Each entry with no file `inputs` stays; the debug keystore, `adbkey`, and the virtual devices of `~/.android` are outside the root.",
    regeneration: "The next build of a project that uses the cache makes each removed entry again.",
};

pub const DART_PUB_CACHE: ClearSpec = ClearSpec {
    id: DART_PUB_CACHE_RULE_ID,
    producer: "dart",
    location: LocationForm::NotAccepted,
    layout: "dart-pub-hosted-v1",
    roots: &[".pub-cache/hosted/*"],
    configuration: None,
    keep: &[".cache"],
    refuse_names: &[],
    units: UnitForm::Directory,
    guard: UnitGuard::RequiredFile("pubspec.yaml"),
    marker: RootMarker::None,
    processes: &["dart", "flutter", "dartaotruntime", "dartvm"],
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "`.cache` and each entry with no `pubspec.yaml` stay; `git` (the clones of Git dependencies), `bin`, and `global_packages` of `~/.pub-cache` are outside the roots.",
    regeneration: "The next `dart pub get` or `flutter pub get` of a project downloads each removed package version again and needs the package repository; an offline get fails for it.",
};

pub const COURSIER_CACHE: ClearSpec = ClearSpec {
    id: COURSIER_CACHE_RULE_ID,
    producer: "coursier",
    location: LocationForm::NotAccepted,
    layout: "coursier-cache-v1",
    roots: &["Library/Caches/Coursier/v1"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Directory,
    guard: UnitGuard::None,
    marker: RootMarker::AnyChild(&["https", "http"]),
    processes: &["java", "cs", "coursier", "scala-cli", "bloop"],
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "Each child that is not a directory stays; `arc` (the extracted archives and JVMs) and `jvm` of the Coursier cache are outside the root.",
    regeneration: "The next resolution of a build downloads each removed artifact again and needs its repository; an offline build fails for it.",
};

pub const IVY_CACHE: ClearSpec = ClearSpec {
    id: IVY_CACHE_RULE_ID,
    producer: "ivy",
    location: LocationForm::NotAccepted,
    layout: "ivy-cache-v1",
    roots: &[".ivy2/cache"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Directory,
    guard: UnitGuard::None,
    marker: RootMarker::ChildNameContains("resolved-"),
    processes: &["java", "ant"],
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "The files of the root (the resolved descriptors) stay; `~/.ivy2/local`, which holds the modules that a person published locally, is outside the root.",
    regeneration: "The next resolution downloads each removed module again and needs its repository. A module that only the cache had, for example from a repository that is gone, cannot be resolved again.",
};

pub const ELECTRON_CACHE_NAMES: &[&str] = &[
    "Cache",
    "Code Cache",
    "GPUCache",
    "DawnCache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
    "GrShaderCache",
    "ShaderCache",
];

pub const ELECTRON_HTTP_CACHES: ClearSpec = ClearSpec {
    id: ELECTRON_HTTP_CACHES_RULE_ID,
    producer: "electron",
    location: LocationForm::NotAccepted,
    layout: "electron-http-caches-v1",
    roots: &[
        "Library/Application Support/Slack",
        "Library/Application Support/discord",
        "Library/Application Support/Notion",
        "Library/Application Support/obsidian",
        "Library/Application Support/Postman",
        "Library/Application Support/Signal",
        "Library/Application Support/Figma",
    ],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Directory,
    guard: UnitGuard::NameIn(ELECTRON_CACHE_NAMES),
    marker: RootMarker::ChildFile(&["Local State"]),
    processes: &[
        "Slack", "Discord", "Notion", "Obsidian", "Postman", "Signal", "Figma",
    ],
    rebuild_cost: RebuildCost::Low,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "Each child of the data folder that is not a cache directory of the list stays: the cookies, the history, the local storage, IndexedDB, the service workers, the preferences, and the extension data. The folder itself is never a unit.",
    regeneration: "The application downloads its web content again and compiles its scripts and shaders again at its next start, so the first start is slower and needs a network for content that is not in the application bundle.",
};

pub const EDITOR_CACHE_NAMES: &[&str] = &[
    "Cache",
    "Code Cache",
    "GPUCache",
    "DawnCache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
    "GrShaderCache",
    "ShaderCache",
    "CachedData",
    "CachedExtensionVSIXs",
    "CachedProfilesData",
];

const EDITOR_PROCESSES: &[&str] = &[
    "Electron",
    "Code",
    "Code - Insiders",
    "VSCodium",
    "Cursor",
    "Windsurf",
    "code",
    "cursor",
];

pub const EDITOR_CACHES: ClearSpec = ClearSpec {
    id: EDITOR_CACHES_RULE_ID,
    producer: "vscode",
    location: LocationForm::NotAccepted,
    layout: "editor-caches-v1",
    roots: &[
        "Library/Application Support/Code",
        "Library/Application Support/Code - Insiders",
        "Library/Application Support/VSCodium",
        "Library/Application Support/Cursor",
        "Library/Application Support/Windsurf",
    ],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Directory,
    guard: UnitGuard::NameIn(EDITOR_CACHE_NAMES),
    marker: RootMarker::AnyChild(&["User"]),
    processes: EDITOR_PROCESSES,
    rebuild_cost: RebuildCost::Low,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "`User` (the settings, the snippets, the workspace storage, and the history), `Backups`, `logs`, the extensions, and each other child that is not a cache directory of the list stay. The folder itself is never a unit.",
    regeneration: "The editor compiles its scripts again at its next start, and downloads an extension package again when it installs that extension again.",
};

pub const EDITOR_WORKSPACE_STORAGE: ClearSpec = ClearSpec {
    id: EDITOR_WORKSPACE_STORAGE_RULE_ID,
    producer: "vscode",
    location: LocationForm::NotAccepted,
    layout: "editor-workspace-storage-v1",
    roots: &[
        "Library/Application Support/Code/User/workspaceStorage",
        "Library/Application Support/Code - Insiders/User/workspaceStorage",
        "Library/Application Support/VSCodium/User/workspaceStorage",
        "Library/Application Support/Cursor/User/workspaceStorage",
        "Library/Application Support/Windsurf/User/workspaceStorage",
    ],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Directory,
    guard: UnitGuard::RequiredFile("workspace.json"),
    marker: RootMarker::Sibling("globalStorage"),
    processes: EDITOR_PROCESSES,
    rebuild_cost: RebuildCost::High,
    minimum_age: QUIET_HOUR,
    eviction: false,
    kept: "Each entry stays: the rule has the inspection mode only and no removal mode.",
    regeneration: "No tool makes an entry again: it can hold the unsaved state, the local history, and the chat history of the editor for one folder.",
};

pub const PYENV_VERSIONS: ClearSpec = ClearSpec {
    id: PYENV_VERSIONS_RULE_ID,
    producer: "pyenv",
    location: LocationForm::NotAccepted,
    layout: "pyenv-versions-v1",
    roots: &[".pyenv/versions"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Directory,
    guard: UnitGuard::None,
    marker: RootMarker::Sibling("shims"),
    processes: &[],
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: false,
    kept: "Each installed version stays: the rule has the inspection mode only and no removal mode.",
    regeneration: "`pyenv install VERSION` builds a removed version again. A project that names the version fails until then.",
};

pub const RBENV_VERSIONS: ClearSpec = ClearSpec {
    id: RBENV_VERSIONS_RULE_ID,
    producer: "rbenv",
    location: LocationForm::NotAccepted,
    layout: "rbenv-versions-v1",
    roots: &[".rbenv/versions"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Directory,
    guard: UnitGuard::None,
    marker: RootMarker::Sibling("shims"),
    processes: &[],
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: false,
    kept: "Each installed version stays: the rule has the inspection mode only and no removal mode.",
    regeneration: "`rbenv install VERSION` builds a removed version again. A project that names the version fails until then.",
};

pub const NODENV_VERSIONS: ClearSpec = ClearSpec {
    id: NODENV_VERSIONS_RULE_ID,
    producer: "nodenv",
    location: LocationForm::NotAccepted,
    layout: "nodenv-versions-v1",
    roots: &[".nodenv/versions"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Directory,
    guard: UnitGuard::None,
    marker: RootMarker::Sibling("shims"),
    processes: &[],
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: false,
    kept: "Each installed version stays: the rule has the inspection mode only and no removal mode.",
    regeneration: "`nodenv install VERSION` downloads a removed version again. A project that names the version fails until then.",
};

pub const RUSTUP_TOOLCHAINS: ClearSpec = ClearSpec {
    id: RUSTUP_TOOLCHAINS_RULE_ID,
    producer: "rustup",
    location: LocationForm::NotAccepted,
    layout: "rustup-toolchains-v1",
    roots: &[".rustup/toolchains"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Directory,
    guard: UnitGuard::None,
    marker: RootMarker::SiblingFile("settings.toml"),
    processes: &[],
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: false,
    kept: "Each installed version stays: the rule has the inspection mode only and no removal mode.",
    regeneration: "`rustup toolchain install NAME` downloads a removed toolchain again. A project with a `rust-toolchain.toml` that names it installs it again at its next build.",
};

pub const ANDROID_AVD: ClearSpec = ClearSpec {
    id: ANDROID_AVD_RULE_ID,
    producer: "android-emulator",
    location: LocationForm::NotAccepted,
    layout: "android-avd-v1",
    roots: &[".android/avd"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Directory,
    guard: UnitGuard::RequiredFile("config.ini"),
    marker: RootMarker::None,
    processes: &["qemu-system-aarch64", "qemu-system-x86_64", "emulator"],
    rebuild_cost: RebuildCost::High,
    minimum_age: QUIET_HOUR,
    eviction: false,
    kept: "Each installed version stays: the rule has the inspection mode only and no removal mode.",
    regeneration: "No tool makes a removed device again with its data: a person makes a new device with Android Studio or `avdmanager create avd`.",
};

pub const NVM_VERSIONS: ClearSpec = ClearSpec {
    id: NVM_VERSIONS_RULE_ID,
    producer: "nvm",
    location: LocationForm::NotAccepted,
    layout: "nvm-versions-v1",
    roots: &[".nvm/versions/node"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Directory,
    guard: UnitGuard::RequiredFile("LICENSE"),
    marker: RootMarker::None,
    processes: &[],
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: false,
    kept: "Each installed version stays: the rule has the inspection mode only and no removal mode.",
    regeneration: "`nvm install VERSION` downloads a removed version again. A project that names the version fails until then.",
};

pub const USER_JDKS: ClearSpec = ClearSpec {
    id: USER_JDKS_RULE_ID,
    producer: "jdk",
    location: LocationForm::NotAccepted,
    layout: "user-jdks-v1",
    roots: &["Library/Java/JavaVirtualMachines"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Directory,
    guard: UnitGuard::RequiredFile("Contents/Info.plist"),
    marker: RootMarker::None,
    processes: &["java"],
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: false,
    kept: "Each JDK stays: the rule has the inspection mode only and no removal mode.",
    regeneration: "The tool that installed the JDK, for example an IDE, downloads it again. A build that names this JDK fails until then.",
};

pub const SDKMAN_CANDIDATES: ClearSpec = ClearSpec {
    id: SDKMAN_CANDIDATES_RULE_ID,
    producer: "sdkman",
    location: LocationForm::NotAccepted,
    layout: "sdkman-candidates-v1",
    roots: &[".sdkman/candidates"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::GroupedDirectory,
    guard: UnitGuard::None,
    marker: RootMarker::Sibling("bin"),
    processes: &[],
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: false,
    kept: "Each installed version stays: the rule has the inspection mode only and no removal mode.",
    regeneration: "`sdk install CANDIDATE VERSION` downloads a removed version again. A project that names the version fails until then.",
};

pub const ASDF_INSTALLS: ClearSpec = ClearSpec {
    id: ASDF_INSTALLS_RULE_ID,
    producer: "asdf",
    location: LocationForm::NotAccepted,
    layout: "asdf-installs-v1",
    roots: &[".asdf/installs"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::GroupedDirectory,
    guard: UnitGuard::None,
    marker: RootMarker::Sibling("plugins"),
    processes: &[],
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: false,
    kept: "Each installed version stays: the rule has the inspection mode only and no removal mode.",
    regeneration: "`asdf install PLUGIN VERSION` installs a removed version again. A project whose `.tool-versions` names the version fails until then.",
};

pub const MISE_INSTALLED_VERSIONS: ClearSpec = ClearSpec {
    id: MISE_INSTALLED_VERSIONS_RULE_ID,
    producer: "mise",
    location: LocationForm::NotAccepted,
    layout: "mise-installed-versions-v1",
    roots: &[".local/share/mise/installs"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::GroupedDirectory,
    guard: UnitGuard::None,
    marker: RootMarker::ChildFile(&[".mise-installs.toml"]),
    processes: &[],
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: false,
    kept: "Each installed version stays: the rule has the inspection mode only and no removal mode.",
    regeneration: "`mise install TOOL@VERSION` installs a removed version again. A project whose configuration names the version fails until then.",
};

pub const LIMA_DOWNLOADS: ClearSpec = ClearSpec {
    id: LIMA_DOWNLOADS_RULE_ID,
    producer: "lima",
    location: LocationForm::NotAccepted,
    layout: "lima-download-cache-v1",
    roots: &["Library/Caches/lima/download/by-url-sha256"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Directory,
    guard: UnitGuard::HexName(64),
    marker: RootMarker::None,
    processes: &["limactl", "colima"],
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "Each entry whose name is not the 64 hexadecimal digits of a download address stays, and so does each regular file of the root.",
    regeneration: "The next `limactl start` with an image that is not in the cache downloads it again and needs the image server or a mirror. An instance that exists keeps its own disk.",
};

pub const COLIMA_DOWNLOADS: ClearSpec = ClearSpec {
    id: COLIMA_DOWNLOADS_RULE_ID,
    producer: "colima",
    location: LocationForm::NotAccepted,
    layout: "colima-download-cache-v1",
    roots: &["Library/Caches/colima/caches"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::RegularFile,
    guard: UnitGuard::HexName(64),
    marker: RootMarker::None,
    processes: &["colima", "limactl"],
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "Each entry whose name is not the 64 hexadecimal digits of a download address stays, for example a partial download.",
    regeneration: "The next `colima start` with an image that is not in the cache downloads it again and needs the image server or a mirror. An instance that exists keeps its own disk.",
};

pub const SCCACHE: ClearSpec = ClearSpec {
    id: SCCACHE_RULE_ID,
    producer: "sccache",
    location: LocationForm::NotAccepted,
    layout: "sccache-disk-cache-v1",
    roots: &["Library/Caches/Mozilla.sccache"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Directory,
    guard: UnitGuard::HexName(1),
    marker: RootMarker::None,
    processes: &["sccache"],
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "`preprocessor` and each other entry whose name is not one hexadecimal digit stay.",
    regeneration: "The next build compiles each source again whose result was in a removed directory, and the cache fills again.",
};

pub const JULIA_COMPILED: ClearSpec = ClearSpec {
    id: JULIA_COMPILED_RULE_ID,
    producer: "julia",
    location: LocationForm::NotAccepted,
    layout: "julia-compiled-v1",
    roots: &[".julia/compiled"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::GroupedDirectory,
    guard: UnitGuard::None,
    marker: RootMarker::SiblingAny(&["environments", "registries"]),
    processes: &["julia"],
    rebuild_cost: RebuildCost::Medium,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "Each entry directly below a version directory that is not a directory stays.",
    regeneration: "The next `using` of a removed package compiles it again, which can take minutes for a large package.",
};

/// The specifications of this module, in the sequence of the registry
/// table of section 10.
pub const COMPOSER_FILES: ClearSpec = ClearSpec {
    id: COMPOSER_FILES_RULE_ID,
    producer: "composer",
    location: LocationForm::NotAccepted,
    layout: "composer-files-v1",
    roots: &["Library/Caches/composer/files"],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Directory,
    guard: UnitGuard::None,
    marker: RootMarker::SiblingAny(&["repo"]),
    processes: &["composer", "php"],
    rebuild_cost: RebuildCost::Low,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "The repository metadata cache `repo`, the version control cache `vcs` (Git clones), and the configuration of Composer stay: the root is the `files` folder only.",
    regeneration: "The next `composer install` downloads each removed package archive again and needs the package repository.",
};

pub const CABAL_PACKAGES: ClearSpec = ClearSpec {
    id: CABAL_PACKAGES_RULE_ID,
    producer: "cabal",
    location: LocationForm::NotAccepted,
    layout: "cabal-packages-v1",
    roots: &[
        ".cabal/packages/hackage.haskell.org",
        ".cache/cabal/packages/hackage.haskell.org",
    ],
    configuration: None,
    keep: &[],
    refuse_names: &[],
    units: UnitForm::Directory,
    guard: UnitGuard::None,
    marker: RootMarker::ChildFile(&["01-index.tar"]),
    processes: &["cabal", "ghc"],
    rebuild_cost: RebuildCost::Low,
    minimum_age: QUIET_HOUR,
    eviction: true,
    kept: "The package index files `01-index.*` and each other regular file of the root, the store of built packages, and the configuration of cabal stay.",
    regeneration: "The next build that needs a removed package downloads its source archive again from Hackage.",
};

pub const CLEAR_SPECS: &[ClearSpec] = &[
    CARGO_REGISTRY,
    GRADLE_CACHES,
    MAVEN_REPOSITORY,
    RUBYGEMS_CACHE,
    DENO_REMOTE,
    DENO_NPM,
    DENO_GEN,
    NUGET_PACKAGES,
    NUGET_HTTP_CACHE,
    SWIFTPM_CACHE,
    ZIG_GLOBAL_CACHE,
    HEX_PACKAGES,
    REBAR3_HEX,
    BUN_CACHE,
    YARN_BERRY_CACHE,
    NPM_NPX_CACHE,
    PLAYWRIGHT_BROWSERS,
    NODE_GYP_HEADERS,
    ELECTRON_DOWNLOADS,
    FIREBASE_EMULATORS,
    COREPACK_CACHE,
    POETRY_ARTIFACTS,
    CONDA_PACKAGE_ARCHIVES,
    PYENV_DOWNLOADS,
    PRE_COMMIT_REPOSITORIES,
    MODEL_UNREFERENCED_BLOBS,
    CLAUDE_CODE_SCRATCH,
    XCODE_DEVICE_SUPPORT,
    XCODE_CACHE,
    XCODE_MODULE_CACHE,
    XCODE_COMPILATION_CACHE,
    XCODE_PREVIEW_SUPPORT,
    XCODE_DOCUMENTATION_CACHE,
    SIMULATOR_CACHES,
    XCODE_ARCHIVES,
    GRADLE_WRAPPER_DISTS,
    ANDROID_NDK,
    JETBRAINS_CACHES,
    CLAUDE_CODE_VERSIONS,
    GRADLE_JDKS,
    ANDROID_BUILD_CACHE,
    DART_PUB_CACHE,
    COURSIER_CACHE,
    IVY_CACHE,
    ELECTRON_HTTP_CACHES,
    EDITOR_CACHES,
    EDITOR_WORKSPACE_STORAGE,
    COMPOSER_FILES,
    CABAL_PACKAGES,
    PYENV_VERSIONS,
    RBENV_VERSIONS,
    NODENV_VERSIONS,
    RUSTUP_TOOLCHAINS,
    ANDROID_AVD,
    NVM_VERSIONS,
    USER_JDKS,
    SDKMAN_CANDIDATES,
    ASDF_INSTALLS,
    MISE_INSTALLED_VERSIONS,
    LIMA_DOWNLOADS,
    COLIMA_DOWNLOADS,
    SCCACHE,
    JULIA_COMPILED,
];

const MINUTE: u64 = 60_000_000_000;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;
const GIBIBYTE: u64 = 1 << 30;

/// The minimum age of most clear rules: one hour, which protects a
/// download in progress.
pub const QUIET_HOUR: Nanoseconds = Nanoseconds::new(HOUR);

/// The minimum age of the scratch files and logs of a tool: seven days.
pub const QUIET_WEEK: Nanoseconds = Nanoseconds::new(7 * DAY);

/// The age after which the process evidence of a clear rule is not
/// current.
pub const CLEAR_EVIDENCE_EXPIRY: Nanoseconds = Nanoseconds::new(30_000_000_000);

/// The specification of the clear rule `id`, when `id` is one.
#[must_use]
pub fn spec_of(id: &str) -> Option<&'static ClearSpec> {
    CLEAR_SPECS.iter().find(|spec| spec.id == id)
}

/// Whether `id` is the identity of a clear rule.
#[must_use]
pub fn is_clear_rule(id: &str) -> bool {
    spec_of(id).is_some()
}

/// The executables of the producer of the clear rule `id`, when `id` is
/// one.
#[must_use]
pub fn process_names(id: &str) -> Option<&'static [&'static str]> {
    spec_of(id).map(|spec| spec.processes)
}

/// The declaration of the rule of `spec`. The layout is `proposed`; the
/// implementation has the inspection mode and the manual eviction, and no
/// automatic eviction.
///
/// The retention, the activity windows, and the budget are values of a
/// proposed rule. No promotion record confirms them (section 3). A clear
/// rule removes data that a project can use now, so the age is only the
/// quiet time of one hour that protects a download in progress.
fn declaration(spec: &ClearSpec) -> Result<RuleDeclaration, RegistryError> {
    let path = |text: &str| {
        LosslessPath::from_bytes(text).map_err(|_| RegistryError::Declaration("a path"))
    };
    Ok(RuleDeclaration {
        reference: RuleRef {
            id: RuleId::new(spec.id)
                .map_err(|_| RegistryError::Declaration("the rule identity"))?,
            revision: RuleRevisionId::new(revision_of_spec(spec))
                .map_err(|_| RegistryError::Declaration("the rule revision"))?,
        },
        owner: RuleOwner {
            producer: spec.producer.to_owned(),
            attribution: OwnerAttribution::ProducerLayout,
        },
        layouts: vec![LayoutSupport {
            layout: spec.layout.to_owned(),
            lifecycle: LifecycleState::Proposed,
            hard_links: HardLinkPolicy::Refuse,
        }],
        // The default locations are discovery hints: a pattern with `*` is
        // expanded by the discovery ([`resolve`]), and the approved root of
        // a manual plan is the root that the discovery bound.
        roots: spec
            .roots
            .iter()
            .filter(|root| !root.starts_with('/'))
            .map(|root| {
                Ok(ApprovedRoot {
                    base: RootBase::ProducerConfiguration,
                    relative: path(root)?,
                })
            })
            .collect::<Result<Vec<ApprovedRoot>, RegistryError>>()?,
        retention: Retention {
            age_basis: AgeBasis::FilesystemMetadata,
            minimum_age: spec.minimum_age,
        },
        activity: ActivityProtocol {
            checks: vec![ActivityCheck::ProducerProcessAbsent],
            quiescence: Nanoseconds::new(10 * MINUTE),
            evidence_expiry: CLEAR_EVIDENCE_EXPIRY,
        },
        exclusions: RuleExclusions {
            // The kept children, relative to each root.
            descendants: spec
                .keep
                .iter()
                .map(|name| path(name))
                .collect::<Result<Vec<LosslessPath>, RegistryError>>()?,
            supported_object_types: vec![
                FileObjectType::RegularFile,
                FileObjectType::Directory,
                FileObjectType::SymbolicLink,
            ],
            skip_hard_linked: true,
        },
        // No automatic mode: a clear rule is manual only (owner decision of
        // 2026-11-22). A rule with no eviction has the inspection only.
        modes: if spec.eviction {
            vec![RuleMode::Inspection, RuleMode::ManualEviction]
        } else {
            vec![RuleMode::Inspection]
        },
        deletion_method: DeletionMethod::BoundedUnlink,
        executor: ExecutorRole::User,
        rebuild_cost: spec.rebuild_cost,
        budget: RuleBudget {
            per_candidate: WorkCharge::new(
                Bytes::new(50 * GIBIBYTE),
                crate::executor::fs::ExecutorLimits::TREE_ITEMS,
            ),
            per_pass: WorkCharge::new(Bytes::new(200 * GIBIBYTE), EntryCount::new(4_000_000)),
            measurement_expiry: Nanoseconds::new(10 * MINUTE),
        },
    })
}

/// One clear rule: its checked declaration and its reviewed facts.
#[derive(Debug, Clone)]
pub struct ClearRule {
    rule: Rule,
    spec: &'static ClearSpec,
}

impl ClearRule {
    fn new(spec: &'static ClearSpec) -> Result<Self, RegistryError> {
        let rule: Rule = Checked::new(declaration(spec)?).map_err(RegistryError::Incomplete)?;
        Ok(Self { rule, spec })
    }

    /// The rule with `lifecycle` for its layout, limited to a manual mode:
    /// a state that permits an automatic eviction becomes
    /// [`LifecycleState::ManualActionValidated`] with the same evidence.
    #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
    fn with_lifecycle(self, lifecycle: &LifecycleState) -> Result<Self, RegistryError> {
        // A rule with the inspection only keeps the state of its
        // declaration: no state permits a removal under it.
        if !self.spec.eviction {
            return Ok(self);
        }
        let manual: LifecycleState = match lifecycle {
            LifecycleState::AutomaticEvictionValidated { evidence } => {
                LifecycleState::ManualActionValidated {
                    evidence: evidence.clone(),
                }
            }
            other => other.clone(),
        };
        Ok(Self {
            rule: super::registry::with_lifecycle(&self.rule, &manual)?,
            ..self
        })
    }

    /// The checked declaration of the rule revision.
    pub fn rule(&self) -> &Rule {
        &self.rule
    }

    /// The reviewed facts of the rule.
    pub fn spec(&self) -> &'static ClearSpec {
        self.spec
    }
}

/// The clear rules of this build.
#[derive(Debug, Clone)]
pub struct ClearRules {
    rules: Vec<ClearRule>,
}

impl ClearRules {
    /// Makes the rules with the declarations of this build.
    pub(super) fn new() -> Result<Self, RegistryError> {
        Ok(Self {
            rules: CLEAR_SPECS
                .iter()
                .map(ClearRule::new)
                .collect::<Result<Vec<ClearRule>, RegistryError>>()?,
        })
    }

    /// The rules with `lifecycle`, limited to a manual mode. Only a test
    /// build has this function.
    #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
    pub(super) fn with_lifecycle(self, lifecycle: &LifecycleState) -> Result<Self, RegistryError> {
        Ok(Self {
            rules: self
                .rules
                .into_iter()
                .map(|rule| rule.with_lifecycle(lifecycle))
                .collect::<Result<Vec<ClearRule>, RegistryError>>()?,
        })
    }

    /// Each rule, in the sequence of the registry table.
    pub fn all(&self) -> &[ClearRule] {
        &self.rules
    }

    /// The rule with the identity `id`.
    pub fn get(&self, id: &str) -> Option<&ClearRule> {
        self.rules
            .iter()
            .find(|rule| rule.rule.reference.id.as_str() == id)
    }

    /// The checked declarations.
    pub(super) fn rules(&self) -> impl Iterator<Item = &Rule> {
        self.rules.iter().map(ClearRule::rule)
    }
}

/// Where the path of one root comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RootSource {
    /// The documented default location, as a discovery hint.
    Default {
        /// The pattern of the default location, relative to the home
        /// directory.
        pattern: &'static str,
    },
    /// A location of `[[cleanup.caches.locations]]`.
    Location,
    /// A configuration file of the producer.
    Configuration {
        /// The file, relative to the home directory.
        file: &'static str,
    },
}

/// One root of a clear rule on this host, before its binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClearRootEntry {
    /// Where the path comes from.
    pub source: RootSource,
    /// The path. `None` when the source gives no usable path.
    pub path: Option<PathBuf>,
    /// The stable reason that the source gives no path.
    pub problem: Option<&'static str>,
}

/// The roots of the rule `spec` for the home directory `home`.
///
/// The roots are the paths of [`ClearSpec::roots`], each component `*`
/// replaced by each directory at that place, in name order, to
/// [`MAX_EXPANDED_ROOTS`] roots. A directory whose name starts with `.` and
/// a symbolic link are not expanded. A pattern with no `*` gives its path
/// also when it does not exist: the binding reports that it is absent.
/// For `maven.repository`, a `localRepository` of `~/.m2/settings.xml`
/// replaces the default, as `docs/CLEANUP_RULES.md` section 12 says.
///
/// The second value is false when the expansion stopped at its bound.
#[must_use]
pub fn resolve(
    spec: &ClearSpec,
    home: &Path,
    system_root: &Path,
    locations: &[PathBuf],
) -> (Vec<ClearRootEntry>, bool) {
    let (mut entries, complete) = default_roots(spec, home, system_root);
    // A configured location adds its roots beside the others and hides none
    // of them. A root that an earlier entry already has is not added twice.
    let children: &[&str] = match spec.location {
        LocationForm::NotAccepted => &[],
        LocationForm::Itself => &[""],
        LocationForm::Below(children) => children,
    };
    for location in locations {
        for child in children {
            let path: PathBuf = if child.is_empty() {
                location.clone()
            } else {
                location.join(child)
            };
            if entries
                .iter()
                .any(|entry| entry.path.as_deref() == Some(path.as_path()))
            {
                continue;
            }
            entries.push(ClearRootEntry {
                source: RootSource::Location,
                path: Some(path),
                problem: None,
            });
        }
    }
    (entries, complete)
}

/// The roots of the documented default locations of `spec` and, for
/// `maven.repository`, of the settings of Maven.
fn default_roots(spec: &ClearSpec, home: &Path, system_root: &Path) -> (Vec<ClearRootEntry>, bool) {
    if spec.configuration == Some(RootConfiguration::MavenSettings) {
        let (configured, file) = maven_local_repository(home);
        match configured {
            Configured::Unset => {}
            Configured::Path(path) => {
                return (
                    vec![ClearRootEntry {
                        source: RootSource::Configuration { file },
                        path: Some(path),
                        problem: None,
                    }],
                    true,
                );
            }
            Configured::Problem(problem) => {
                return (
                    vec![ClearRootEntry {
                        source: RootSource::Configuration { file },
                        path: None,
                        problem: Some(problem),
                    }],
                    true,
                );
            }
        }
    }
    let mut entries: Vec<ClearRootEntry> = Vec::new();
    let mut complete: bool = true;
    for pattern in spec.roots {
        let source = RootSource::Default { pattern };
        if !pattern.split('/').any(|component| component == "*") {
            entries.push(ClearRootEntry {
                source,
                path: Some(match pattern.strip_prefix('/') {
                    Some(rest) => system_root.join(rest),
                    None => home.join(pattern),
                }),
                problem: None,
            });
            continue;
        }
        let room: usize = MAX_EXPANDED_ROOTS.saturating_sub(entries.len());
        let (paths, finished) = expand(home, system_root, pattern, room);
        complete = complete && finished;
        entries.extend(paths.into_iter().map(|path| ClearRootEntry {
            source: source.clone(),
            path: Some(path),
            problem: None,
        }));
    }
    (entries, complete)
}

/// The paths of `pattern` below `home`, at most `room`. The second value
/// is false when more paths exist.
fn expand(home: &Path, system_root: &Path, pattern: &str, room: usize) -> (Vec<PathBuf>, bool) {
    // A pattern that starts with `/` is an absolute path, for example the
    // Ruby of Homebrew.
    let (start, relative): (PathBuf, &str) = match pattern.strip_prefix('/') {
        Some(rest) => (system_root.to_path_buf(), rest),
        None => (home.to_path_buf(), pattern),
    };
    let mut current: Vec<PathBuf> = vec![start];
    let mut complete: bool = true;
    for component in relative.split('/') {
        let mut next: Vec<PathBuf> = Vec::new();
        for base in current {
            if component != "*" {
                next.push(base.join(component));
                continue;
            }
            let Ok(entries) = std::fs::read_dir(&base) else {
                continue;
            };
            // The names are sorted before the cut, so the roots that the
            // bound keeps are the first ones in name order.
            let mut listed: usize = 0;
            let mut names: Vec<PathBuf> = Vec::new();
            for entry in entries.filter_map(Result::ok) {
                listed = listed.saturating_add(1);
                if listed > MAX_EXPANSION_ENTRIES {
                    complete = false;
                    break;
                }
                let name: PathBuf = PathBuf::from(entry.file_name());
                let is_directory: bool = !name.as_os_str().as_encoded_bytes().starts_with(b".")
                    && std::fs::symlink_metadata(base.join(&name))
                        .is_ok_and(|metadata| metadata.is_dir());
                if is_directory {
                    names.push(name);
                }
            }
            names.sort();
            next.extend(names.into_iter().map(|name| base.join(name)));
        }
        if next.len() > MAX_EXPANDED_ROOTS {
            next.truncate(MAX_EXPANDED_ROOTS);
            complete = false;
        }
        current = next;
    }
    // A pattern gives only the paths that exist: a version directory with
    // no cache has no root.
    let mut paths: Vec<PathBuf> = current
        .into_iter()
        .filter(|path| std::fs::symlink_metadata(path).is_ok())
        .collect();
    if paths.len() > room {
        paths.truncate(room);
        complete = false;
    }
    (paths, complete)
}

/// The largest number of directories that the walk to the artifact
/// directories of a Maven repository reads.
pub const MAX_ARTIFACT_WALK_DIRECTORIES: usize = 200_000;

/// The largest depth of an artifact directory below the root.
pub const MAX_ARTIFACT_DEPTH: usize = 16;

/// The largest number of entries of one directory that the check of an
/// artifact directory reads.
const MAX_ARTIFACT_PROBE_ENTRIES: usize = 4_096;

/// The largest size of a `_remote.repositories` record that the rule reads.
pub const MAX_REMOTE_RECORD_BYTES: u64 = 64 * 1024;

/// The name of the record of Maven Resolver of the origin of each file of
/// a version directory.
pub const REMOTE_RECORD: &str = "_remote.repositories";

/// Whether `directory` is an artifact directory of a Maven repository: a
/// directory with a version directory `VERSION` (not a symbolic link) that
/// holds a regular file whose name starts with `NAME-` and ends with `.pom`
/// or `.jar`, where `NAME` is the name of `directory`. A group directory has
/// no such file one level down.
#[must_use]
pub fn is_artifact_directory(directory: &Path) -> bool {
    let Some(name) = directory.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let prefix: String = format!("{name}-");
    let Ok(versions) = std::fs::read_dir(directory) else {
        return false;
    };
    for version in versions
        .filter_map(Result::ok)
        .take(MAX_ARTIFACT_PROBE_ENTRIES)
    {
        let path: PathBuf = version.path();
        if !std::fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_dir()) {
            continue;
        }
        let Ok(files) = std::fs::read_dir(&path) else {
            continue;
        };
        let found: bool = files
            .filter_map(Result::ok)
            .take(MAX_ARTIFACT_PROBE_ENTRIES)
            .any(|file| {
                let name = file.file_name();
                let Some(name) = name.to_str() else {
                    return false;
                };
                name.starts_with(&prefix)
                    && Path::new(name)
                        .extension()
                        .is_some_and(|extension| extension == "pom" || extension == "jar")
                    && std::fs::symlink_metadata(file.path())
                        .is_ok_and(|metadata| metadata.is_file())
            });
        if found {
            return true;
        }
    }
    false
}

/// The artifact directories below `root`, relative to it, in name order, at
/// most `limit`. The walk reads only directories that are not symbolic
/// links and that are on the device `device`, to [`MAX_ARTIFACT_DEPTH`]
/// and [`MAX_ARTIFACT_WALK_DIRECTORIES`]; it does not enter an artifact
/// directory or a directory whose name starts with `.`. The second value is
/// false when a bound stopped the walk or a directory could not be read.
#[must_use]
pub fn artifact_directories(root: &Path, device: u64, limit: usize) -> (Vec<PathBuf>, bool) {
    use std::os::unix::fs::MetadataExt as _;

    let mut units: Vec<PathBuf> = Vec::new();
    let mut complete: bool = true;
    let mut visited: usize = 0;
    let mut pending: Vec<(PathBuf, usize)> = vec![(PathBuf::new(), 0)];
    while let Some((relative, depth)) = pending.pop() {
        visited = visited.saturating_add(1);
        if visited > MAX_ARTIFACT_WALK_DIRECTORIES {
            return (units, false);
        }
        let directory: PathBuf = root.join(&relative);
        if depth > 0 && is_artifact_directory(&directory) {
            if units.len() >= limit {
                return (units, false);
            }
            units.push(relative);
            continue;
        }
        if depth >= MAX_ARTIFACT_DEPTH {
            complete = false;
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&directory) else {
            complete = false;
            continue;
        };
        let mut children: Vec<PathBuf> = Vec::new();
        for entry in entries {
            let Ok(entry) = entry else {
                complete = false;
                continue;
            };
            let name = entry.file_name();
            if name.as_encoded_bytes().starts_with(b".") {
                continue;
            }
            let is_directory: bool = std::fs::symlink_metadata(entry.path())
                .is_ok_and(|metadata| metadata.is_dir() && metadata.dev() == device);
            if is_directory {
                children.push(relative.join(name));
            }
        }
        // The stack takes the last name first, so the sequence of the
        // result is the name order.
        children.sort();
        pending.extend(children.into_iter().rev().map(|child| (child, depth + 1)));
    }
    (units, complete)
}

#[must_use]
pub fn grouped_directories(root: &Path, device: u64, limit: usize) -> (Vec<PathBuf>, bool) {
    use std::os::unix::fs::MetadataExt as _;

    let listing = |directory: &Path| -> Option<Vec<(std::ffi::OsString, std::fs::Metadata)>> {
        let mut found: Vec<(std::ffi::OsString, std::fs::Metadata)> = Vec::new();
        for entry in std::fs::read_dir(directory).ok()? {
            let entry = entry.ok()?;
            if found.len() >= MAX_ARTIFACT_WALK_DIRECTORIES {
                return None;
            }
            let metadata = std::fs::symlink_metadata(entry.path()).ok()?;
            found.push((entry.file_name(), metadata));
        }
        found.sort_by(|left, right| left.0.cmp(&right.0));
        Some(found)
    };
    let mut units: Vec<PathBuf> = Vec::new();
    let Some(groups) = listing(root) else {
        return (units, false);
    };
    for (group, metadata) in groups {
        if group.as_encoded_bytes().starts_with(b".")
            || !metadata.is_dir()
            || metadata.dev() != device
        {
            continue;
        }
        let Some(versions) = listing(&root.join(&group)) else {
            return (units, false);
        };
        for (version, metadata) in versions {
            if metadata.file_type().is_symlink() {
                continue;
            }
            if units.len() >= limit {
                return (units, false);
            }
            units.push(Path::new(&group).join(version));
        }
    }
    (units, true)
}

/// The settings file of Maven, relative to the home directory.
pub const MAVEN_SETTINGS: &str = ".m2/settings.xml";

/// What a configuration file says about the root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::rules) enum Configured {
    /// The file does not exist or names no location.
    Unset,
    /// The file names this location.
    Path(PathBuf),
    /// The file names a location that the rule cannot use, or cannot be
    /// read. The rule then has no root: the default can be a directory
    /// that Maven no longer uses.
    Problem(&'static str),
}

/// The value of `localRepository` of `~/.m2/settings.xml`.
///
/// The file is read as text, to [`MAX_SETTINGS_BYTES`]: XML comments are
/// left out, and the one element `localRepository` gives the value. The
/// property `${user.home}` is replaced with the home directory. A value
/// with another property or an entity, a relative value, a value with a
/// `.` or `..` component, and a value that is not below the home directory
/// give a problem. Two elements give a problem.
pub(in crate::rules) fn maven_local_repository(home: &Path) -> (Configured, &'static str) {
    let user: Configured = read_settings(&home.join(MAVEN_SETTINGS), home);
    if user != Configured::Unset {
        return (in_work_tree(user, home), MAVEN_SETTINGS);
    }
    for file in MAVEN_GLOBAL_SETTINGS {
        let path: PathBuf = if file.starts_with('/') {
            PathBuf::from(file)
        } else {
            home.join(file)
        };
        let global: Configured = read_settings(&path, home);
        if global != Configured::Unset {
            return (in_work_tree(global, home), file);
        }
    }
    (Configured::Unset, MAVEN_SETTINGS)
}

/// The global settings files of the Maven installations that the rule can
/// locate with no tool run: Homebrew on Apple silicon and on Intel, and
/// the current version of SDKMAN! (relative to the home directory). The
/// first file that names a location is used, after the settings of the
/// user. Another installation (`MAVEN_HOME`, a Maven of an IDE, a
/// distribution of the Maven Wrapper) is not read.
pub const MAVEN_GLOBAL_SETTINGS: [&str; 3] = [
    "/opt/homebrew/opt/maven/libexec/conf/settings.xml",
    "/usr/local/opt/maven/libexec/conf/settings.xml",
    ".sdkman/candidates/maven/current/conf/settings.xml",
];

/// `configured`, or a problem when its path is in a Git work tree: a
/// directory from the path up to the home directory (not included) has a
/// `.git` entry. A local repository in a project folder can be the work of
/// the user.
fn in_work_tree(configured: Configured, home: &Path) -> Configured {
    let Configured::Path(path) = &configured else {
        return configured;
    };
    let in_tree: bool = path
        .ancestors()
        .take_while(|ancestor| *ancestor != home)
        .any(|ancestor| std::fs::symlink_metadata(ancestor.join(".git")).is_ok());
    if in_tree {
        Configured::Problem("configuration_in_work_tree")
    } else {
        configured
    }
}

/// The value of `localRepository` of the settings file `file`.
fn read_settings(file: &Path, home: &Path) -> Configured {
    let metadata = match std::fs::symlink_metadata(file) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Configured::Unset;
        }
        Err(_) => return Configured::Problem("configuration_not_readable"),
    };
    if !metadata.is_file() {
        return Configured::Problem("configuration_not_regular_file");
    }
    if metadata.len() > MAX_SETTINGS_BYTES {
        return Configured::Problem("configuration_too_large");
    }
    let Ok(bytes) = std::fs::read(file) else {
        return Configured::Problem("configuration_not_readable");
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return Configured::Problem("configuration_not_text");
    };
    local_repository_of(&text, home)
}

/// The value of `localRepository` in the text of a settings file.
pub(in crate::rules) fn local_repository_of(text: &str, home: &Path) -> Configured {
    const OPEN: &str = "<localRepository>";
    const CLOSE: &str = "</localRepository>";
    let Some(text) = without_comments(text) else {
        return Configured::Problem("configuration_not_valid");
    };
    let mut values: Vec<&str> = Vec::new();
    let mut rest: &str = &text;
    while let Some(start) = rest.find(OPEN) {
        let after: &str = &rest[start + OPEN.len()..];
        let Some(end) = after.find(CLOSE) else {
            return Configured::Problem("configuration_not_valid");
        };
        values.push(after[..end].trim());
        rest = &after[end + CLOSE.len()..];
    }
    let value: &str = match values.as_slice() {
        [] => return Configured::Unset,
        [value] => value,
        _ => return Configured::Problem("configuration_conflicting"),
    };
    let Some(home_text) = home.to_str() else {
        return Configured::Problem("configuration_not_resolved");
    };
    let expanded: String = value.replace("${user.home}", home_text);
    if expanded.contains("${") || expanded.contains('&') || expanded.contains('<') {
        return Configured::Problem("configuration_not_resolved");
    }
    let path: PathBuf = PathBuf::from(expanded);
    let plain: bool = path.is_absolute()
        && path
            .components()
            .all(|component| matches!(component, Component::RootDir | Component::Normal(_)));
    if !plain {
        return Configured::Problem("configuration_not_absolute");
    }
    if path == home || !path.starts_with(home) {
        return Configured::Problem("configuration_outside_home");
    }
    Configured::Path(path)
}

/// The text with each XML comment left out. `None` when a comment has no
/// end.
fn without_comments(text: &str) -> Option<String> {
    let mut out: String = String::with_capacity(text.len());
    let mut rest: &str = text;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        let after: &str = &rest[start + 4..];
        let end: usize = after.find("-->")?;
        rest = &after[end + 3..];
    }
    out.push_str(rest);
    Some(out)
}
