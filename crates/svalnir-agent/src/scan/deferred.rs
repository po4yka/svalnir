//! The default deferred folders of a two-phase scan
//! (`docs/RESOURCE_MODEL.md` section 8, "Two-phase scan").

use std::path::Path;

use svalnir_core::file::LosslessPath;

/// The folder below the home directory whose children a window scan
/// defers: each application container is a large tree of small files.
const CONTAINERS: &str = "Library/Containers";

/// The deferred folders of a scan of `root` for the user of `home`: the
/// folder `~/Library/Containers` when it is strictly below `root`, else
/// none. The function reads no file.
#[must_use]
pub fn default_deferred_folders(root: &Path, home: &Path) -> Vec<LosslessPath> {
    let containers = home.join(CONTAINERS);
    if containers != root
        && containers.starts_with(root)
        && let Ok(path) = LosslessPath::from_path(&containers)
    {
        vec![path]
    } else {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::default_deferred_folders;

    #[test]
    fn the_containers_folder_is_deferred_only_below_the_root() {
        let home = Path::new("/Users/someone");
        let deferred = default_deferred_folders(home, home);
        assert_eq!(deferred.len(), 1);
        assert_eq!(deferred[0].as_bytes(), b"/Users/someone/Library/Containers");
        assert_eq!(
            default_deferred_folders(Path::new("/Users/someone/Library"), home).len(),
            1
        );
        assert_eq!(
            default_deferred_folders(Path::new("/Users/someone/Library/Containers"), home),
            []
        );
        assert_eq!(
            default_deferred_folders(Path::new("/Users/someone/Documents"), home),
            []
        );
    }
}
