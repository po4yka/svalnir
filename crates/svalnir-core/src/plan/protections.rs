use super::paths::{PathSet, is_canonical};
use crate::config::Protections;
use crate::file::LosslessPath;
use crate::process::{ProcessAssociation, ProcessIdentity};

#[derive(Debug, Default)]
pub struct ExcludedPaths(PathSet);

impl ExcludedPaths {
    #[must_use]
    pub fn resolve(protections: &Protections, home: Option<&LosslessPath>) -> Self {
        Self(PathSet::resolve(protections.excluded_paths.iter(), home))
    }

    #[must_use]
    pub const fn is_unresolved(&self) -> bool {
        self.0.unresolved
    }

    #[must_use]
    pub fn overlaps(&self, path: &LosslessPath) -> bool {
        self.0.overlaps(path)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each field is one independent reason of the stop plan builder"
)]
pub struct ProcessProtection {
    pub bundle_id: bool,
    pub executable_path: bool,
    pub home_unresolved: bool,
    pub executable_unknown: bool,
    pub path_not_canonical: bool,
}

impl ProcessProtection {
    #[must_use]
    pub const fn is_protected(&self) -> bool {
        self.bundle_id || self.executable_path
    }

    #[must_use]
    pub const fn is_unknown(&self) -> bool {
        self.home_unresolved || self.executable_unknown || self.path_not_canonical
    }
}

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
