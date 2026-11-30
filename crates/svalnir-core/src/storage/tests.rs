use std::borrow::Cow;
use std::collections::HashSet;

use crate::file::LosslessPath;
use crate::process::Uid;

use super::rules::{BUILTIN_RULES, Marker, MarkerKind, MarkerProbe, Matcher, NoMarkers};
use super::{
    CATEGORY_COUNT, Classifier, ClassifierContext, Confidence, DirectoryLayout, LeafKind,
    StorageCategory,
};

const HOME: &str = "/Users/ada";

/// A probe that finds the markers whose name is in its list, at each level.
struct Markers(Vec<&'static str>);

impl MarkerProbe for Markers {
    fn has_marker(&mut self, _levels_up: usize, marker: &Marker) -> bool {
        self.0.contains(&marker.name.as_ref())
    }
}

/// A probe that records each question.
#[derive(Default)]
struct Recorder(Vec<(usize, String)>);

impl MarkerProbe for Recorder {
    fn has_marker(&mut self, levels_up: usize, marker: &Marker) -> bool {
        self.0.push((levels_up, marker.name.to_string()));
        true
    }
}

fn layout(name: &'static str, directory: &'static str, marker: &'static str) -> DirectoryLayout {
    DirectoryLayout {
        layout: Cow::Borrowed(name),
        directory: Cow::Borrowed(directory),
        project_markers: vec![Marker {
            name: Cow::Borrowed(marker),
            kind: MarkerKind::File,
        }],
        inner_marker: None,
        confidence: Confidence::High,
    }
}

fn context() -> ClassifierContext {
    ClassifierContext {
        home: Some(LosslessPath::from_bytes(HOME.as_bytes().to_vec()).unwrap()),
        user: Some(Uid::new(501)),
        search_roots: vec![
            LosslessPath::from_bytes(b"/Users/ada/Documents/Code".to_vec()).unwrap(),
        ],
        layouts: vec![
            layout("node-modules", "node_modules", "package.json"),
            DirectoryLayout {
                inner_marker: Some(Cow::Borrowed("CACHEDIR.TAG")),
                ..layout("cargo-target", "target", "Cargo.toml")
            },
            layout("terraform-providers", ".terraform/providers", "*.tf"),
            layout("egg-info", "*.egg-info", "setup.py"),
        ],
    }
}

/// The category of `path`, with each directory placed below the root `/`
/// one name at a time, as a scan does.
fn walk(classifier: &Classifier, path: &str, probe: &mut dyn MarkerProbe) -> StorageCategory {
    let mut placement = classifier.place_root(b"/", probe);
    let mut current = String::new();
    for name in path.split('/').filter(|name| !name.is_empty()) {
        current.push('/');
        current.push_str(name);
        placement = classifier.place_directory(&placement, current.as_bytes(), probe);
    }
    placement.category()
}

fn category(path: &str) -> StorageCategory {
    let classifier = Classifier::new(&context());
    walk(
        &classifier,
        path,
        &mut Markers(vec![
            "package.json",
            "Cargo.toml",
            "CACHEDIR.TAG",
            "*.tf",
            "setup.py",
        ]),
    )
}

#[test]
fn the_list_has_twelve_categories_in_the_order_of_the_table() {
    assert_eq!(StorageCategory::ALL.len(), CATEGORY_COUNT);
    for (index, category) in StorageCategory::ALL.iter().enumerate() {
        assert_eq!(category.index(), index);
        let encoded = serde_json::to_string(category).unwrap();
        assert_eq!(encoded, format!("\"{}\"", category.id()));
    }
    assert!(StorageCategory::System.is_fallback());
    assert!(StorageCategory::Other.is_fallback());
    assert!(!StorageCategory::Trash.is_fallback());
}

#[test]
fn the_rule_identifiers_are_unique_and_name_their_category() {
    let classifier = Classifier::new(&context());
    let mut seen: HashSet<&str> = HashSet::new();
    for rule in classifier.rules() {
        assert!(seen.insert(rule.id.as_ref()), "duplicate {}", rule.id);
        let prefix = format!("{}.", rule.category.id());
        assert!(rule.id.starts_with(&prefix), "{}", rule.id);
        assert!(!rule.label.is_empty() && rule.explanation.ends_with('.'));
        assert!(!rule.category.is_fallback(), "{}", rule.id);
    }
    assert_eq!(classifier.rules().len(), BUILTIN_RULES.len() + 4);
}

#[test]
fn each_home_location_of_the_table_has_its_category() {
    let cases: [(&str, StorageCategory); 30] = [
        ("/Applications/Safari.app", StorageCategory::Applications),
        (
            "/System/Applications/Mail.app",
            StorageCategory::Applications,
        ),
        (
            "/Users/ada/Applications/Tool.app",
            StorageCategory::Applications,
        ),
        (
            "/Users/ada/Library/Application Support/x",
            StorageCategory::Applications,
        ),
        (
            "/Users/ada/Library/Containers/com.x",
            StorageCategory::Applications,
        ),
        (
            "/Users/ada/Library/Group Containers/g",
            StorageCategory::Applications,
        ),
        (
            "/Users/ada/Library/Developer/CoreSimulator",
            StorageCategory::DeveloperData,
        ),
        (
            "/Users/ada/.rustup/toolchains",
            StorageCategory::DeveloperData,
        ),
        (
            "/Users/ada/.local/share/mise/installs",
            StorageCategory::DeveloperData,
        ),
        ("/Users/ada/.ollama/models", StorageCategory::DeveloperData),
        (
            "/Users/ada/.cache/huggingface/hub",
            StorageCategory::DeveloperData,
        ),
        (
            "/Users/ada/Library/Developer/Xcode/DerivedData/App-abc",
            StorageCategory::BuildOutput,
        ),
        ("/Users/ada/Library/Caches/com.x", StorageCategory::Caches),
        (
            "/Users/ada/Library/Containers/com.x/Data/Library/Caches/y",
            StorageCategory::Caches,
        ),
        ("/Users/ada/.cache/pip", StorageCategory::Caches),
        ("/Users/ada/.cargo/registry/cache", StorageCategory::Caches),
        ("/Users/ada/go/pkg/mod/github.com", StorageCategory::Caches),
        (
            "/Users/ada/Library/Containers/com.docker.docker/Data/vms/0",
            StorageCategory::ContainerStorage,
        ),
        (
            "/Users/ada/.colima/default",
            StorageCategory::ContainerStorage,
        ),
        ("/Users/ada/Desktop/a", StorageCategory::Documents),
        ("/Users/ada/Documents/b", StorageCategory::Documents),
        ("/Users/ada/Downloads/c", StorageCategory::Documents),
        (
            "/Users/ada/Pictures/Photos Library.photoslibrary",
            StorageCategory::Pictures,
        ),
        ("/Users/ada/Movies/m", StorageCategory::Media),
        ("/Users/ada/Music/n", StorageCategory::Media),
        (
            "/Users/ada/Library/Mobile Documents/com~apple~CloudDocs",
            StorageCategory::CloudFolders,
        ),
        (
            "/Users/ada/Library/CloudStorage/Provider",
            StorageCategory::CloudFolders,
        ),
        ("/Users/ada/.Trash/old", StorageCategory::Trash),
        ("/Volumes/Backup/.Trashes/501/x", StorageCategory::Trash),
        (
            "/Users/ada/Documents/Code/app",
            StorageCategory::DeveloperData,
        ),
    ];
    for (path, expected) in cases {
        assert_eq!(category(path), expected, "{path}");
    }
}

#[test]
fn an_object_that_no_location_contains_has_a_fallback_category() {
    assert_eq!(category("/Users/ada/notes"), StorageCategory::Other);
    assert_eq!(category("/Users/ada"), StorageCategory::Other);
    assert_eq!(
        category("/Users/ada/Library/Preferences"),
        StorageCategory::Other
    );
    assert_eq!(category("/usr/local/lib"), StorageCategory::System);
    assert_eq!(category("/Users"), StorageCategory::System);
    // The Trash of another user on a volume is not the Trash of this user.
    assert_eq!(
        category("/Volumes/Backup/.Trashes/502"),
        StorageCategory::System
    );
    // With no known home directory, the fallback is `other`.
    let classifier = Classifier::new(&ClassifierContext::default());
    assert_eq!(
        walk(&classifier, "/usr/local", &mut NoMarkers),
        StorageCategory::Other
    );
}

#[test]
fn the_deepest_location_wins() {
    assert_eq!(
        category("/Users/ada/Documents/web/node_modules/react"),
        StorageCategory::BuildOutput
    );
    assert_eq!(
        category("/Users/ada/Documents/Code/app/target/debug"),
        StorageCategory::BuildOutput
    );
    assert_eq!(
        category("/Users/ada/Documents/Code/app/src"),
        StorageCategory::DeveloperData
    );
}

#[test]
fn the_earlier_category_wins_for_one_path() {
    // A search root that is also the Documents folder is developer data.
    let mut with_documents = context();
    with_documents.search_roots =
        vec![LosslessPath::from_bytes(b"/Users/ada/Documents".to_vec()).unwrap()];
    let classifier = Classifier::new(&with_documents);
    assert_eq!(
        walk(&classifier, "/Users/ada/Documents/x", &mut NoMarkers),
        StorageCategory::DeveloperData
    );
}

#[test]
fn a_layout_needs_its_name_and_a_marker() {
    let classifier = Classifier::new(&context());
    assert_eq!(
        walk(
            &classifier,
            "/Users/ada/Documents/web/node_modules",
            &mut NoMarkers
        ),
        StorageCategory::Documents
    );
    // `target` needs the project marker and the inner marker.
    assert_eq!(
        walk(
            &classifier,
            "/Users/ada/Documents/rs/target",
            &mut Markers(vec!["Cargo.toml"])
        ),
        StorageCategory::Documents
    );
    assert_eq!(
        walk(
            &classifier,
            "/Users/ada/Documents/rs/target",
            &mut Markers(vec!["Cargo.toml", "CACHEDIR.TAG"])
        ),
        StorageCategory::BuildOutput
    );
}

#[test]
fn a_layout_asks_for_its_markers_at_the_project_directory() {
    let classifier = Classifier::new(&context());
    let parent = classifier.place_root(b"/Users/ada/Documents/tf/.terraform", &mut NoMarkers);
    let mut probe = Recorder::default();
    let placement = classifier.place_directory(
        &parent,
        b"/Users/ada/Documents/tf/.terraform/providers",
        &mut probe,
    );
    assert_eq!(placement.category(), StorageCategory::BuildOutput);
    // Two names: the project directory is two levels above the candidate.
    assert_eq!(probe.0, vec![(2, "*.tf".to_owned())]);
    assert!(placement.matched().is_some());
}

#[test]
fn a_pattern_layout_matches_the_name_and_never_a_skipped_name() {
    let classifier = Classifier::new(&context());
    assert_eq!(
        walk(
            &classifier,
            "/Users/ada/Documents/py/pkg.egg-info",
            &mut Markers(vec!["setup.py"])
        ),
        StorageCategory::BuildOutput
    );
    assert_eq!(
        walk(
            &classifier,
            "/Users/ada/Documents/py/.git",
            &mut Markers(vec!["setup.py"])
        ),
        StorageCategory::Documents
    );
}

#[test]
fn an_extension_rule_applies_to_a_regular_file_only() {
    let classifier = Classifier::new(&context());
    let downloads = classifier.place_root(b"/Users/ada/Downloads", &mut NoMarkers);
    let image = classifier.place_leaf(&downloads, b"disk.VMDK", LeafKind::File);
    assert_eq!(image.category, StorageCategory::ContainerStorage);
    assert!(image.matched.is_some());
    let link = classifier.place_leaf(&downloads, b"disk.vmdk", LeafKind::Symlink);
    assert_eq!(link.category, StorageCategory::Documents);
    assert_eq!(link.matched, None);
    let hidden = classifier.place_leaf(&downloads, b".vmdk", LeafKind::File);
    assert_eq!(hidden.category, StorageCategory::Documents);
}

#[test]
fn a_path_rule_names_a_leaf_too() {
    let classifier = Classifier::new(&context());
    let home = classifier.place_root(HOME.as_bytes(), &mut NoMarkers);
    let leaf = classifier.place_leaf(&home, b"Desktop", LeafKind::Symlink);
    assert_eq!(leaf.category, StorageCategory::Documents);
}

#[test]
fn the_names_ignore_the_case_of_ascii_letters() {
    assert_eq!(
        category("/users/ADA/library/caches/x"),
        StorageCategory::Caches
    );
}

#[test]
fn the_root_placement_is_the_placement_of_a_walk_with_no_marker() {
    // A deterministic random walk: each path of names from a small set has
    // the same category when it is placed in one step and one name at a
    // time. With no marker, no layout matches, so the two methods agree.
    let names: [&str; 14] = [
        "Users",
        "ada",
        "Library",
        "Caches",
        "Containers",
        "Data",
        "Documents",
        ".cache",
        "huggingface",
        "node_modules",
        "Volumes",
        ".Trashes",
        "501",
        "x",
    ];
    let classifier = Classifier::new(&context());
    let mut state: u64 = 0x5EED;
    for _ in 0..2_000 {
        let mut path = String::new();
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        let length = 1 + (state >> 60) as usize % 7;
        for _ in 0..length {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            path.push('/');
            path.push_str(names[(state >> 33) as usize % names.len()]);
        }
        let once = classifier.place_root(path.as_bytes(), &mut NoMarkers);
        let stepwise = walk(&classifier, &path, &mut NoMarkers);
        assert_eq!(once.category(), stepwise, "{path}");
        let count = StorageCategory::ALL
            .iter()
            .filter(|category| **category == stepwise)
            .count();
        assert_eq!(count, 1);
    }
}

#[test]
fn a_child_with_no_rule_has_the_category_of_its_parent() {
    let classifier = Classifier::new(&context());
    let mut probe = Markers(vec!["package.json"]);
    for start in [
        "/Users/ada/Documents",
        "/Users/ada/.cache",
        "/opt",
        "/Users/ada/x",
    ] {
        let parent = classifier.place_root(start.as_bytes(), &mut probe);
        let child_path = format!("{start}/plain-name");
        let child = classifier.place_directory(&parent, child_path.as_bytes(), &mut probe);
        assert_eq!(child.category(), parent.category(), "{start}");
        assert_eq!(child.matched(), None);
        assert_eq!(child.location(), parent.location());
    }
}

#[test]
fn each_builtin_matcher_is_a_path_an_extension_or_a_context_rule() {
    for rule in &BUILTIN_RULES {
        match &rule.matcher {
            Matcher::HomePath(path) | Matcher::AbsolutePath(path) => {
                assert!(!path.is_empty() && !path.ends_with('/'), "{}", rule.id);
            }
            Matcher::Extension(name) => {
                assert_eq!(name.to_ascii_lowercase(), name.as_ref(), "{}", rule.id);
            }
            Matcher::VolumeTrash | Matcher::SearchRoot => {}
            Matcher::Layout(_) => panic!("a layout comes from the context: {}", rule.id),
        }
    }
}
