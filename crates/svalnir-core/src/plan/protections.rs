//! The `[protections]` predicates that the plan builders and the
//! coordinator share.
//!
//! The builders apply the table when they make a plan. The coordinator
//! applies the same predicates again at admission, with the table of the
//! policy revision in effect, so a plan that a different process built, or
//! that an older configuration allowed, is examined against the table now
//! (`docs/ACTION_CONTRACTS.md` section 4). The process predicate is the one
//! copy that the stop builder and the coordinator use. The path predicate
//! is the `PathSet::overlaps` comparison that the cleanup and owner
//! builders also use; the coordinator applies it to the resolved forms of
//! a path too, so admission is at least as strict as the builders. The
//! module reads no clock, file, or process.

use super::paths::{PathSet, is_canonical};
use crate::config::Protections;
use crate::file::LosslessPath;
use crate::process::{ProcessAssociation, ProcessIdentity};

/// The resolved `[protections].excluded_paths` of a configuration.
#[derive(Debug, Default)]
pub struct ExcludedPaths(PathSet);

impl ExcludedPaths {
    /// Resolves the list. A path that starts from the home directory needs a
    /// usable `home`; with none, [`is_unresolved`](Self::is_unresolved) is
    /// true.
    #[must_use]
    pub fn resolve(protections: &Protections, home: Option<&LosslessPath>) -> Self {
        Self(PathSet::resolve(protections.excluded_paths.iter(), home))
    }

    /// True when a `~/` path could not be resolved, so the list is not
    /// complete. A caller that needs the list refuses the target.
    #[must_use]
    pub const fn is_unresolved(&self) -> bool {
        self.0.unresolved
    }

    /// True when an excluded path is `path`, contains it, or is inside it.
    #[must_use]
    pub fn overlaps(&self, path: &LosslessPath) -> bool {
        self.0.overlaps(path)
    }
}

/// The result of the user protections of a configuration for the processes
/// of one target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each field is one independent reason of the stop plan builder"
)]
pub struct ProcessProtection {
    /// A process claims a bundle identifier of
    /// `[protections].protected_bundle_ids`, verified or not.
    pub bundle_id: bool,
    /// An executable is at or below a path of
    /// `[protections].protected_executable_paths`.
    pub executable_path: bool,
    /// A `~/` path of the list could not be resolved.
    pub home_unresolved: bool,
    /// The list is not empty and a process has no executable evidence.
    pub executable_unknown: bool,
    /// An executable path is not absolute and canonical, so a comparison
    /// by component can miss a protection.
    pub path_not_canonical: bool,
}

impl ProcessProtection {
    /// True when the table protects a process of the target.
    #[must_use]
    pub const fn is_protected(&self) -> bool {
        self.bundle_id || self.executable_path
    }

    /// True when the table cannot be applied to the evidence.
    #[must_use]
    pub const fn is_unknown(&self) -> bool {
        self.home_unresolved || self.executable_unknown || self.path_not_canonical
    }
}

/// Applies `[protections].protected_bundle_ids` and
/// `[protections].protected_executable_paths` to `processes`.
#[must_use]
pub fn process_protection(
    protections: &Protections,
    home: Option<&LosslessPath>,
    processes: &[ProcessIdentity],
) -> ProcessProtection {
    let bundle_id: bool = processes.iter().any(|process| {
        let ProcessAssociation::Application {
            bundle_identifier, ..
        } = &process.association
        else {
            return false;
        };
        protections
            .protected_bundle_ids
            .iter()
            .any(|protected| protected.as_str().eq_ignore_ascii_case(bundle_identifier))
    });
    let protected_paths: PathSet =
        PathSet::resolve(protections.protected_executable_paths.iter(), home);
    let executable_path: bool = processes
        .iter()
        .filter_map(|process| process.executable.as_ref())
        .any(|executable| protected_paths.covers(&executable.path));
    let executables_known: bool = processes.iter().all(|process| process.executable.is_some());
    let path_not_canonical: bool = !processes
        .iter()
        .filter_map(|process| process.executable.as_ref())
        .all(|executable| is_canonical(&executable.path));
    ProcessProtection {
        bundle_id,
        path_not_canonical,
        executable_path,
        home_unresolved: protected_paths.unresolved,
        executable_unknown: !protections.protected_executable_paths.is_empty()
            && !executables_known,
    }
}

/// The entries of `[protections].protected_executable_paths` that cover
/// `executable`: the executable is at one of them or below it. Each entry is
/// its text in the configuration grammar. A `~/` entry with no known home
/// directory covers nothing here.
#[must_use]
pub fn executable_protections(
    protections: &Protections,
    home: Option<&LosslessPath>,
    executable: &LosslessPath,
) -> Vec<String> {
    protections
        .protected_executable_paths
        .iter()
        .filter(|entry| PathSet::resolve(std::iter::once(*entry), home).covers(executable))
        .map(ToString::to_string)
        .collect()
}
