//! The limits of a request of a coding agent (`clean apply --coding-agent`,
//! which `svalnir mcp` gives for each `apply`; `docs/INTERFACES.md` section
//! 17).
//!
//! A coding agent can prepare a `trash` plan of each entry that a scan
//! found, and the digest of its own plan is its approval. A text that the
//! agent read can thus make it move data that the user did not name. The
//! `[protections]` table protects the personal folders only. So a plan of
//! named entries from a coding agent is refused when a target:
//!
//! - is, is in, or contains a location of [`HOME_LOCATIONS`] or
//!   [`ROOT_LOCATIONS`] (credentials, the data of applications, and
//!   installed applications);
//! - is in a Git directory: a directory with the name `.git`, or a
//!   directory with `HEAD`, `objects`, and `refs`; or
//! - is a directory that holds a Git repository, or that the repository
//!   check could not examine in full.
//!
//! The one exception to the last two limits is the worktree plan that
//! [`super::worktree::coding_agent_accepts`] accepts: two targets, the
//! verdict `no_work_seen`, and `landed` `yes`. Each other limit applies to it.
//!
//! A location is compared by the identity of its object (the device and
//! the inode), not by its text only: the target, each directory that
//! contains it, and each directory that contains a location are read. So a
//! symbolic link, a second path of the data volume, and a name in a
//! different case or normalization form give the same answer. The text is
//! compared too, with the case of ASCII letters ignored.
//!
//! A check that cannot be made refuses the plan. The limits apply to a plan
//! of the `trash` and `permanent` modes; a plan of the `evict` mode has the
//! checks of its reviewed rule. A user in a terminal does not give the
//! option and keeps the selection of each entry outside the protected
//! locations.

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use svalnir_core::action::{ErrorFamily, Plan, TargetBinding};
use svalnir_core::file::LosslessPath;

use super::clean;
use crate::output::{ErrorBody, ErrorStage};

/// The locations below the home directory that a request of a coding
/// agent cannot change: credentials and keys, the configuration of tools,
/// and the data of applications. A location can be a file, such as the
/// credential files of package managers and of Git.
pub(crate) const HOME_LOCATIONS: [&str; 24] = [
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker",
    ".config",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    ".cargo/credentials.toml",
    ".cargo/credentials",
    ".password-store",
    "Applications",
    "Library/Keychains",
    "Library/Cookies",
    "Library/Safari",
    "Library/Application Support",
    "Library/Containers",
    "Library/Group Containers",
    "Library/Mail",
    "Library/Messages",
    "Library/Preferences",
    "Library/Accounts",
];

/// The absolute locations that a request of a coding agent cannot change.
pub(crate) const ROOT_LOCATIONS: [&str; 1] = ["/Applications"];

/// The largest number of directory targets that the repository check
/// examines. A plan with more is refused.
const MAX_REPOSITORY_CHECKS: usize = 256;

/// The end of each refusal: who can apply the plan. The reader of the
/// message can be the coding agent, so the text names the user.
const USER_CAN_APPLY: &str = "the user can apply the plan in a terminal with `svalnir clean apply`; the command made no change";

/// The identity of a file object: its device and its inode.
type Object = (u64, u64);

/// Why a check gave no answer.
struct Incomplete(String);

fn refusal(code: &'static str, plan: &Plan, message: String) -> ErrorBody {
    ErrorBody::new(
        code,
        ErrorFamily::Eligibility,
        ErrorStage::Admission,
        message,
    )
    .with_fields(&["coding_agent"])
    .with_plan(plan.plan_id.as_str())
}

/// One protected location that exists: its resolved path, its object, and
/// the object of each directory that contains it.
struct Location {
    path: PathBuf,
    object: Object,
    ancestors: Vec<Object>,
}

/// The object of `path` and of each directory that contains it, from the
/// path to `/`, with no symbolic link followed. `None` when one of them
/// cannot be read.
fn chain_of(path: &Path) -> Option<Vec<Object>> {
    path.ancestors()
        .map(|ancestor| {
            std::fs::symlink_metadata(ancestor)
                .ok()
                .map(|metadata| (metadata.dev(), metadata.ino()))
        })
        .collect()
}

/// The protected locations that exist now. A location that is a symbolic
/// link is the directory that the link names.
fn locations(home: &Path) -> Result<Vec<Location>, Incomplete> {
    let candidates = HOME_LOCATIONS
        .iter()
        .map(|location| home.join(location))
        .chain(ROOT_LOCATIONS.iter().map(PathBuf::from));
    let mut found: Vec<Location> = Vec::new();
    for candidate in candidates {
        let path: PathBuf = match std::fs::canonicalize(&candidate) {
            Ok(path) => path,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                return Err(Incomplete(
                    "a protected location cannot be resolved".to_owned(),
                ));
            }
        };
        let chain: Vec<Object> = chain_of(&path)
            .ok_or_else(|| Incomplete("a protected location cannot be read".to_owned()))?;
        if let Some((object, ancestors)) = chain.split_first() {
            found.push(Location {
                path,
                object: *object,
                ancestors: ancestors.to_vec(),
            });
        }
    }
    Ok(found)
}

/// True when the text of `path` is `location` or is below it, with the
/// case of ASCII letters ignored.
fn is_at_or_below(path: &Path, location: &Path) -> bool {
    let mut path = path.components();
    location.components().all(|expected| {
        path.next().is_some_and(|found| {
            found
                .as_os_str()
                .as_encoded_bytes()
                .eq_ignore_ascii_case(expected.as_os_str().as_encoded_bytes())
        })
    })
}

/// Whether `form` is a Git directory or is in one: a directory of the path
/// has the name `.git`, or has `HEAD`, `objects`, and `refs`.
fn is_in_git_directory(form: &Path) -> bool {
    form.ancestors().any(|ancestor| {
        let named: bool = ancestor
            .file_name()
            .is_some_and(|name| name.as_encoded_bytes().eq_ignore_ascii_case(b".git"));
        named
            || ["HEAD", "objects", "refs"]
                .iter()
                .all(|name| std::fs::symlink_metadata(ancestor.join(name)).is_ok())
    })
}

/// The answer for one target.
enum Finding {
    Clear,
    ProtectedLocation,
    GitDirectory,
}

/// Examines the bound path `target` against the locations.
fn examine(target: &LosslessPath, locations: &[Location]) -> Result<Finding, Incomplete> {
    let unresolved = || {
        Incomplete(format!(
            "the location of `{}` cannot be resolved",
            target.display_label()
        ))
    };
    // The own location of the entry and the object that it names, each
    // with no symbolic link in its path.
    let forms: Vec<PathBuf> = svalnir_agent::protection::resolved_forms(&target.to_path_buf())
        .iter()
        .map(LosslessPath::to_path_buf)
        .collect();
    if forms.is_empty() {
        return Err(unresolved());
    }
    // Each form is examined for a location before a Git directory is
    // reported, so a target that a caller permits in a Git directory still
    // has each location check.
    let mut in_git_directory: bool = false;
    for form in &forms {
        let chain: Vec<Object> = chain_of(form).ok_or_else(unresolved)?;
        let Some(own) = chain.first() else {
            return Err(unresolved());
        };
        // The target is a location, is in one, or contains one.
        let protected: bool = locations.iter().any(|location| {
            chain.contains(&location.object)
                || location.ancestors.contains(own)
                || is_at_or_below(form, &location.path)
                || is_at_or_below(&location.path, form)
        });
        if protected {
            return Ok(Finding::ProtectedLocation);
        }
        in_git_directory |= is_in_git_directory(form);
    }
    Ok(if in_git_directory {
        Finding::GitDirectory
    } else {
        Finding::Clear
    })
}

/// For the worktree plan that a coding agent can apply, refuses the
/// directory of the worktree when it holds a Git object other than its own
/// `.git` file with the sealed identity, for example a clone in a directory
/// that Git ignores. Its commits would go to the Trash with no check.
fn check_worktree_directory(plan: &Plan) -> Result<(), Result<String, String>> {
    use svalnir_agent::rules::nested_git::{self, DetectionLimits, MarkerKind};
    let Some(directory) = plan
        .worktree
        .as_ref()
        .and_then(|worktree| worktree.directory.as_ref())
    else {
        return Ok(());
    };
    let limits = DetectionLimits {
        max_duration: std::time::Duration::from_secs(10),
        ..DetectionLimits::default()
    };
    let path: PathBuf = directory.path.to_path_buf();
    let detection = nested_git::detect(&path, &limits, None);
    if let Some(problem) = &detection.problem {
        return Err(Err(format!(
            "the repository check of the worktree directory is not complete ({problem:?})"
        )));
    }
    for repository in &detection.repositories {
        let own: bool = repository.work_tree.as_os_str().is_empty()
            && repository.marker == MarkerKind::File
            && repository.marker_name == b".git"
            && repository.object == Some(directory.dot_git);
        if !own {
            return Err(Ok(repository.work_tree.display().to_string()));
        }
    }
    Ok(())
}

/// The principal of an apply request: the command line, or for
/// `--coding-agent` a coding agent with the name that it declares. The
/// name is checked first, then the switch of the configuration in effect,
/// so a refused request changes nothing.
///
/// # Errors
///
/// Returns `invalid_client_name`, or the refusal of [`check_switch`].
pub(crate) fn request_principal(
    arguments: &crate::cli::CleanApplyArgs,
    journal: Option<&svalnir_agent::journal::OperationJournal>,
    plan_id: &svalnir_core::id::PlanId,
) -> Result<svalnir_core::action::Principal, ErrorBody> {
    if !arguments.coding_agent {
        return Ok(super::session::principal());
    }
    let principal = super::session::coding_agent_principal(arguments.client_name.as_deref())?;
    check_switch(journal, plan_id)?;
    Ok(principal)
}

/// Refuses each request of a coding agent when the revision in effect has
/// `[coding_agents].allow_changes = false` (`docs/POLICY_SPEC.md` section
/// 3, "Coding agents"). The key is read at each call. With no revision in
/// effect, and with no journal, the template value `true` applies.
///
/// # Errors
///
/// Returns `coding_agent_changes_disabled` for the key `false`,
/// `policy_revision_source_not_usable` when the text of the revision is
/// not usable, and a journal error for a read that failed.
pub(crate) fn check_switch(
    journal: Option<&svalnir_agent::journal::OperationJournal>,
    plan_id: &svalnir_core::id::PlanId,
) -> Result<(), ErrorBody> {
    use svalnir_agent::client::{CodingAgentChanges, coding_agent_changes};

    let Some(journal) = journal else {
        return Ok(());
    };
    let authority = super::session::read_authority(journal)?.state;
    match coding_agent_changes(journal, &authority) {
        Ok(CodingAgentChanges::Refused) => Err(ErrorBody::new(
            "coding_agent_changes_disabled",
            ErrorFamily::Authority,
            ErrorStage::Admission,
            format!(
                "the configuration in effect does not permit changes from a coding agent (`[coding_agents].allow_changes = false`); only the user can change the key, with `svalnir config apply`; {USER_CAN_APPLY}"
            ),
        )
        .with_fields(&["coding_agent"])
        .with_plan(plan_id.as_str())),
        Ok(CodingAgentChanges::Permitted | CodingAgentChanges::PermittedWithNoRevision) => Ok(()),
        // A key that cannot be read permits nothing.
        Err(error) => Err(super::session::active_config_error(error).with_plan(plan_id.as_str())),
    }
}

/// Refuses the stored `plan` of named entries for a request of a coding
/// agent, as the module documentation specifies. `home` is the home
/// directory of the user.
///
/// # Errors
///
/// Returns the refusal: `coding_agent_location_protected`,
/// `coding_agent_repository_target`, or `coding_agent_check_incomplete`.
pub(crate) fn check(plan: &Plan, home: Option<&Path>) -> Result<(), ErrorBody> {
    let incomplete = |detail: &str| {
        refusal(
            "coding_agent_check_incomplete",
            plan,
            format!(
                "{detail}, so the limits of a request of a coding agent cannot be examined; {USER_CAN_APPLY}"
            ),
        )
    };
    let home: PathBuf = home
        .and_then(|home| std::fs::canonicalize(home).ok())
        .ok_or_else(|| incomplete("the home directory is not known"))?;
    let locations: Vec<Location> =
        locations(&home).map_err(|Incomplete(detail)| incomplete(&detail))?;
    let targets: Vec<LosslessPath> = clean::bound_paths(plan).into_values().collect();
    let file_targets: usize = plan
        .targets
        .iter()
        .filter(|target| matches!(target.binding, TargetBinding::File(_)))
        .count();
    if targets.len() != file_targets {
        return Err(incomplete("a target of the plan has no usable path"));
    }
    for target in &targets {
        match examine(target, &locations).map_err(|Incomplete(detail)| incomplete(&detail))? {
            Finding::Clear => {}
            Finding::ProtectedLocation => {
                return Err(refusal(
                    "coding_agent_location_protected",
                    plan,
                    format!(
                        "the target `{}` is in a location that a request of a coding agent cannot change (credentials, the data of applications, or installed applications); {USER_CAN_APPLY}",
                        target.display_label()
                    ),
                ));
            }
            // The record of an accepted worktree plan is in a Git directory.
            Finding::GitDirectory
                if super::worktree::coding_agent_accepts(plan)
                    && plan
                        .worktree
                        .as_ref()
                        .is_some_and(|worktree| worktree.record == *target) => {}
            Finding::GitDirectory => {
                return Err(refusal(
                    "coding_agent_repository_target",
                    plan,
                    format!(
                        "the target `{}` is in a Git directory; {USER_CAN_APPLY}",
                        target.display_label()
                    ),
                ));
            }
        }
    }
    let directories: Vec<&LosslessPath> = targets
        .iter()
        .filter(|target| {
            std::fs::symlink_metadata(target.to_path_buf()).is_ok_and(|metadata| metadata.is_dir())
        })
        .collect();
    // The directory of an accepted worktree plan holds its own `.git` file,
    // and the plan has its own checks of the work. Each other Git object in
    // it refuses the plan.
    if super::worktree::coding_agent_accepts(plan) {
        return match check_worktree_directory(plan) {
            Ok(()) => Ok(()),
            Err(Ok(found)) => Err(refusal(
                "coding_agent_repository_target",
                plan,
                format!(
                    "the worktree directory holds another Git repository at `{found}`, for example in a directory that Git ignores; {USER_CAN_APPLY}"
                ),
            )),
            Err(Err(detail)) => Err(incomplete(&detail)),
        };
    }
    if directories.len() > MAX_REPOSITORY_CHECKS {
        return Err(incomplete(
            "the plan has more directories than the repository check examines",
        ));
    }
    if let Some(warning) = clean::repository_refusals(directories.into_iter()).first() {
        return Err(refusal(
            "coding_agent_repository_target",
            plan,
            format!(
                "the target `{}` holds a Git repository, or the repository check is not complete ({}); {USER_CAN_APPLY}",
                warning.entry.display_label(),
                warning.code
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(target: &Path, home: &Path) -> Finding {
        let locations: Vec<Location> = locations(home).ok().unwrap();
        examine(&LosslessPath::from_path(target).unwrap(), &locations)
            .ok()
            .unwrap()
    }

    #[test]
    fn a_location_is_found_by_its_object_and_a_different_name_is_clear() {
        let temp = tempfile::tempdir().unwrap();
        let home: PathBuf = std::fs::canonicalize(temp.path()).unwrap().join("home");
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::create_dir_all(home.join("Library/Application Support/App")).unwrap();
        // A name that is not ASCII is not a location, and a name that only
        // starts as a location is not one.
        for plain in ["Проекты/app", ".sshx", "Library/Caches/tool"] {
            std::fs::create_dir_all(home.join(plain)).unwrap();
            assert!(matches!(finding(&home.join(plain), &home), Finding::Clear));
        }
        // The location, an entry in it, and a directory that contains it.
        std::fs::write(home.join(".ssh/id"), b"key").unwrap();
        for protected in [
            ".ssh",
            ".ssh/id",
            "Library",
            "Library/Application Support/App",
        ] {
            assert!(
                matches!(
                    finding(&home.join(protected), &home),
                    Finding::ProtectedLocation
                ),
                "{protected}"
            );
        }
    }

    #[test]
    fn credential_files_and_browser_data_are_locations() {
        let temp = tempfile::tempdir().unwrap();
        let home: PathBuf = std::fs::canonicalize(temp.path()).unwrap().join("home");
        std::fs::create_dir_all(home.join(".cargo/registry/cache")).unwrap();
        std::fs::create_dir_all(home.join(".password-store/work")).unwrap();
        std::fs::create_dir_all(home.join("Library/Cookies")).unwrap();
        std::fs::create_dir_all(home.join("Library/Safari/LocalStorage")).unwrap();
        std::fs::create_dir_all(home.join(".config/gh")).unwrap();
        std::fs::create_dir_all(home.join(".docker")).unwrap();
        for file in [
            ".netrc",
            ".npmrc",
            ".pypirc",
            ".git-credentials",
            ".cargo/credentials.toml",
            ".password-store/work/token.gpg",
            "Library/Cookies/Cookies.binarycookies",
            ".config/gh/hosts.yml",
            ".docker/config.json",
        ] {
            std::fs::write(home.join(file), b"secret").unwrap();
        }
        for protected in [
            // A credential file itself.
            ".netrc",
            ".pypirc",
            ".git-credentials",
            ".cargo/credentials.toml",
            // A directory that contains a credential file.
            ".cargo",
            // A path below a directory location.
            ".password-store/work",
            ".password-store/work/token.gpg",
            "Library/Cookies/Cookies.binarycookies",
            "Library/Safari/LocalStorage",
            ".config/gh/hosts.yml",
            ".docker/config.json",
        ] {
            assert!(
                matches!(
                    finding(&home.join(protected), &home),
                    Finding::ProtectedLocation
                ),
                "{protected}"
            );
        }
        // The caches of Cargo are not credentials.
        assert!(matches!(
            finding(&home.join(".cargo/registry/cache"), &home),
            Finding::Clear
        ));
    }
}
