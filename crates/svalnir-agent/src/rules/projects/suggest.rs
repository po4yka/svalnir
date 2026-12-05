use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use serde::Serialize;
use svalnir_core::process::Uid;

use super::unexplained::markers_in;

pub const SUGGESTED_ROOT_NAMES: [&str; 16] = [
    "Projects",
    "projects",
    "Developer",
    "Development",
    "dev",
    "Code",
    "code",
    "src",
    "Source",
    "repos",
    "Repos",
    "git",
    "GitHub",
    "GitRep",
    "workspace",
    "Sites",
];

const MAX_SUGGEST_CHILDREN: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SuggestedRoot {
    pub path: PathBuf,
    pub relative: String,
    pub marked_directories: usize,
    pub complete: bool,
}

fn own_directory(path: &Path, principal: Uid) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|meta| meta.file_type().is_dir() && meta.uid() == principal.get())
}

fn is_marked(directory: &Path) -> bool {
    std::fs::symlink_metadata(directory.join(".git")).is_ok() || !markers_in(directory).is_empty()
}

#[must_use]
pub fn suggest_roots(home: &Path, principal: Uid) -> Vec<SuggestedRoot> {
    let mut found: Vec<SuggestedRoot> = Vec::new();
    let mut seen: Vec<(u64, u64)> = Vec::new();
    for name in SUGGESTED_ROOT_NAMES {
        let path: PathBuf = home.join(name);
        if !own_directory(&path, principal) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if seen.contains(&(meta.dev(), meta.ino())) {
            continue;
        }
        seen.push((meta.dev(), meta.ino()));
        let mut marked: usize = usize::from(is_marked(&path));
        let mut complete: bool = true;
        if let Ok(read) = std::fs::read_dir(&path) {
            for (index, entry) in read.flatten().enumerate() {
                if index >= MAX_SUGGEST_CHILDREN {
                    complete = false;
                    break;
                }
                let child: PathBuf = entry.path();
                if own_directory(&child, principal) && is_marked(&child) {
                    marked += 1;
                }
            }
        } else {
            complete = false;
        }
        if marked > 0 {
            found.push(SuggestedRoot {
                path,
                relative: name.to_owned(),
                marked_directories: marked,
                complete,
            });
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal(home: &Path) -> Uid {
        Uid::new(std::fs::metadata(home).expect("owner").uid())
    }

    #[test]
    fn marked_folders_are_suggested_and_an_unmarked_folder_is_not() {
        let home = tempfile::tempdir().expect("home");
        std::fs::create_dir_all(home.path().join("Projects/app")).expect("projects");
        std::fs::write(home.path().join("Projects/app/package.json"), "{}").expect("marker");
        std::fs::create_dir_all(home.path().join("Developer/tool/.git")).expect("developer");
        std::fs::create_dir_all(home.path().join("Developer/other")).expect("other");
        std::fs::create_dir_all(home.path().join("code/notes")).expect("code");
        std::fs::write(home.path().join("code/notes/readme.txt"), "x").expect("text");
        std::fs::create_dir_all(home.path().join("Unlisted/app")).expect("unlisted");
        std::fs::write(home.path().join("Unlisted/app/Cargo.toml"), "").expect("cargo");
        let roots: Vec<SuggestedRoot> = suggest_roots(home.path(), principal(home.path()));
        let names: Vec<&str> = roots.iter().map(|root| root.relative.as_str()).collect();
        assert_eq!(names, ["Projects", "Developer"]);
        assert!(
            roots
                .iter()
                .all(|root| root.marked_directories == 1 && root.complete)
        );
    }

    #[test]
    fn a_symbolic_link_is_not_suggested() {
        let home = tempfile::tempdir().expect("home");
        let target = tempfile::tempdir().expect("target");
        std::fs::create_dir_all(target.path().join("app")).expect("app");
        std::fs::write(target.path().join("app/go.mod"), "").expect("marker");
        std::os::unix::fs::symlink(target.path(), home.path().join("Projects")).expect("link");
        assert_eq!(suggest_roots(home.path(), principal(home.path())).len(), 0);
    }
}
