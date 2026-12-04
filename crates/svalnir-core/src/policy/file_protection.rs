use super::control::{ProtectionFact, components, has_prefix};
use super::protection::{LOCAL_DIRECTORY, SYSTEM_DIRECTORIES};
use crate::file::LosslessPath;

pub const VIRTUAL_MEMORY_DIRECTORIES: [&str; 2] = ["/private/var/vm/", "/var/vm/"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileProtectionContext<'a> {
    pub home_directory: Option<&'a LosslessPath>,
    pub state_directory: Option<&'a LosslessPath>,
}

fn is_classifiable(path: &LosslessPath) -> bool {
    let bytes: &[u8] = path.as_bytes();
    let Some(rest) = bytes.strip_prefix(b"/") else {
        return false;
    };
    let rest: &[u8] = rest.strip_suffix(b"/").unwrap_or(rest);
    rest.is_empty()
        || rest
            .split(|byte| *byte == b'/')
            .all(|component| !component.is_empty() && component != b"." && component != b"..")
}

fn overlaps(path: &[Vec<u8>], location: &[Vec<u8>]) -> bool {
    has_prefix(path, location) || has_prefix(location, path)
}

#[must_use]
pub fn paths_overlap(first: &[u8], second: &[u8]) -> bool {
    overlaps(&components(first), &components(second))
}

pub fn file_hard_protection(
    path: &LosslessPath,
    context: &FileProtectionContext<'_>,
) -> ProtectionFact {
    if !is_classifiable(path) {
        return ProtectionFact::Unknown;
    }
    let entry: Vec<Vec<u8>> = components(path.as_bytes());
    let local: Vec<Vec<u8>> = components(LOCAL_DIRECTORY.as_bytes());
    let in_local: bool =
        entry.len() >= local.len() && entry.iter().zip(&local).all(|(a, b)| a == b);
    let system_protected: bool = SYSTEM_DIRECTORIES.iter().any(|directory| {
        let directory: Vec<Vec<u8>> = components(directory.as_bytes());
        has_prefix(&directory, &entry) || (has_prefix(&entry, &directory) && !in_local)
    });
    let memory_protected: bool = VIRTUAL_MEMORY_DIRECTORIES
        .iter()
        .any(|directory| overlaps(&entry, &components(directory.as_bytes())));
    if system_protected || memory_protected {
        return ProtectionFact::Protected;
    }

    let location = |path: Option<&LosslessPath>| {
        path.filter(|path| is_classifiable(path))
            .map(|path| components(path.as_bytes()))
    };
    let state: Option<Vec<Vec<u8>>> = location(context.state_directory);
    let home: Option<Vec<Vec<u8>>> = location(context.home_directory);
    let state_protected: bool = state.as_ref().is_some_and(|state| overlaps(&entry, state));
    let home_protected: bool = home.as_ref().is_some_and(|home| has_prefix(home, &entry));
    if state_protected || home_protected {
        ProtectionFact::Protected
    } else if state.is_none() || home.is_none() {
        ProtectionFact::Unknown
    } else {
        ProtectionFact::NotProtected
    }
}

#[cfg(test)]
mod tests {
    use super::{FileProtectionContext, file_hard_protection, paths_overlap};
    use crate::file::LosslessPath;
    use crate::policy::ProtectionFact;

    fn path(text: &str) -> LosslessPath {
        LosslessPath::from_bytes(text).unwrap()
    }

    #[test]
    fn the_overlap_of_two_paths_fails_closed_for_case_and_normalization() {
        let derived = b"/Users/a/Library/Developer/Xcode/DerivedData/App-abc".as_slice();
        assert!(paths_overlap(derived, derived));
        assert!(paths_overlap(
            b"/Users/a/Library/Developer/Xcode/DerivedData/App-abc/Build",
            derived
        ));
        assert!(paths_overlap(b"/Users/a/Library/Developer", derived));
        assert!(paths_overlap(
            b"/users/a/library/developer/xcode/deriveddata/app-abc",
            derived
        ));
        assert!(paths_overlap(
            "/Users/a/Caf\u{e9}".as_bytes(),
            "/Users/a/Cafe\u{301}/x".as_bytes()
        ));
        assert!(!paths_overlap(b"/Users/a/foo", b"/Users/a/foobar"));
        assert!(!paths_overlap(b"/Users/a/one", b"/Users/a/two"));
    }

    fn protection(entry: &str) -> ProtectionFact {
        let home = path("/Users/a");
        let state = path("/Users/a/Library/Application Support/Svalnir");
        file_hard_protection(
            &path(entry),
            &FileProtectionContext {
                home_directory: Some(&home),
                state_directory: Some(&state),
            },
        )
    }

    #[test]
    fn storage_of_the_operating_system_and_swap_storage_are_protected() {
        for entry in [
            "/System",
            "/System/Library/Caches/com.apple.x",
            "/System/Volumes/VM/swapfile0",
            "/usr",
            "/usr/lib/libz.dylib",
            "/bin/sh",
            "/sbin",
            "/Library/Apple/usr",
            "/private/var/vm",
            "/private/var/vm/swapfile0",
            "/private/var/vm/sleepimage",
            "/var/vm/swapfile1",
            "/SYSTEM/library",
            "/Private/Var/VM/swapfile0",
        ] {
            assert_eq!(protection(entry), ProtectionFact::Protected, "{entry}");
        }
        for entry in ["/", "/private", "/private/var", "/var", "/Library"] {
            assert_eq!(protection(entry), ProtectionFact::Protected, "{entry}");
        }
        for entry in ["/usr/loc\u{e1}l/x", "/usr/\u{df}/y"] {
            assert_eq!(protection(entry), ProtectionFact::Protected, "{entry}");
        }
        for entry in ["/usr/local", "/usr/local/Cellar/x/cache"] {
            assert_eq!(protection(entry), ProtectionFact::NotProtected, "{entry}");
        }
    }

    #[test]
    fn the_state_of_the_control_plane_is_protected() {
        for entry in [
            "/Users/a/Library/Application Support/Svalnir",
            "/Users/a/Library/Application Support/Svalnir/operations.sqlite",
            "/Users/a/Library/Application Support/Svalnir/plans/plan-1.json",
            "/Users/a/Library/Application Support",
            "/Users/a/Library",
            "/users/A/library/application support/svalnir/plans",
        ] {
            assert_eq!(protection(entry), ProtectionFact::Protected, "{entry}");
        }
        assert_eq!(
            protection("/Users/a/Library/Application Support/Other"),
            ProtectionFact::NotProtected
        );
    }

    #[test]
    fn the_home_directory_and_each_directory_that_contains_it_are_protected() {
        for entry in ["/Users/a", "/Users/a/", "/Users", "/USERS/A"] {
            assert_eq!(protection(entry), ProtectionFact::Protected, "{entry}");
        }
        for entry in [
            "/Users/a/Library/Caches/example",
            "/Users/a/Documents/thesis.txt",
            "/Users/ab",
            "/Volumes/Work/build",
            "/private/var/folders/xy/T/cache",
        ] {
            assert_eq!(protection(entry), ProtectionFact::NotProtected, "{entry}");
        }
    }

    #[test]
    fn an_entry_that_the_catalog_cannot_classify_is_unknown() {
        for entry in [
            "Users/a/Library/Caches/example",
            "/Users/a/../b/cache",
            "/Users/a/./cache",
            "/Users//a/cache",
        ] {
            assert_eq!(protection(entry), ProtectionFact::Unknown, "{entry}");
        }
        let home = path("/Users/a");
        let state = path("/Users/a/Library/Application Support/Svalnir");
        let relative = path("Users/a");
        let entry = path("/Volumes/Work/build");
        let with = |home_directory, state_directory| {
            file_hard_protection(
                &entry,
                &FileProtectionContext {
                    home_directory,
                    state_directory,
                },
            )
        };
        assert_eq!(
            with(Some(&home), Some(&state)),
            ProtectionFact::NotProtected
        );
        assert_eq!(with(None, Some(&state)), ProtectionFact::Unknown);
        assert_eq!(with(Some(&home), None), ProtectionFact::Unknown);
        assert_eq!(with(Some(&relative), Some(&state)), ProtectionFact::Unknown);
        assert_eq!(with(Some(&home), Some(&relative)), ProtectionFact::Unknown);

        let system = path("/System/Library");
        let unknown = FileProtectionContext {
            home_directory: None,
            state_directory: None,
        };
        assert_eq!(
            file_hard_protection(&system, &unknown),
            ProtectionFact::Protected
        );
        let inside_state = path("/Users/a/Library/Application Support/Svalnir/x");
        assert_eq!(
            file_hard_protection(
                &inside_state,
                &FileProtectionContext {
                    home_directory: None,
                    state_directory: Some(&state),
                }
            ),
            ProtectionFact::Protected
        );
    }

    #[test]
    fn a_name_in_a_different_normalization_form_stays_protected() {
        let home = path("/Users/jos\u{e9}");
        let state = path("/Users/jos\u{e9}/Library/Application Support/Svalnir");
        let decomposed = path("/Users/jose\u{301}/Library/Application Support/Svalnir/plans");
        assert_eq!(
            file_hard_protection(
                &decomposed,
                &FileProtectionContext {
                    home_directory: Some(&home),
                    state_directory: Some(&state),
                }
            ),
            ProtectionFact::Protected
        );
    }
}
