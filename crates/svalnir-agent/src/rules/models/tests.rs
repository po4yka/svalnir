//! Fixture tests of the inventory of the local model stores. Each test
//! makes a home directory with fixture stores in a temporary directory. No
//! test reads a real store or runs a producer tool.

use std::fs;
use std::os::unix::fs::{MetadataExt as _, symlink};
use std::path::{Path, PathBuf};

use svalnir_core::process::Uid;
use svalnir_core::quantity::Bytes;
use svalnir_core::rule::{LifecycleState, RuleMode};

use super::{
    ModelEntry, ModelStoreHost, ModelStoreInspection, ServerState, StoreOutcome,
    model_entries_for_test,
};
use crate::protection::ProtectedLocations;
use crate::rules::registry::ReviewedRules;
use crate::rules::xcode::ProducerProcesses;
use crate::scan::CancellationToken;

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const D: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const E: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

struct Home {
    _directory: tempfile::TempDir,
    path: PathBuf,
    principal: Uid,
}

impl Home {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path: PathBuf = fs::canonicalize(directory.path()).unwrap().join("home");
        fs::create_dir_all(&path).unwrap();
        let principal: Uid = Uid::new(fs::metadata(&path).unwrap().uid());
        Self {
            _directory: directory,
            path,
            principal,
        }
    }

    fn write(&self, relative: &str, content: &[u8]) -> PathBuf {
        let path: PathBuf = self.path.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        path
    }

    fn inspect(&self, running: ProducerProcesses) -> ModelStoreInspection {
        let state: PathBuf = self.path.join("Library/Application Support/Svalnir");
        fs::create_dir_all(&state).unwrap();
        let locations = ProtectedLocations::resolve(Some(&self.path), Some(&state));
        let processes = move |_: &[&str]| running;
        ReviewedRules::new().unwrap().models().inspect(
            ModelStoreHost {
                principal: self.principal,
                locations: &locations,
                user_exclusions: &[],
                processes: &processes,
            },
            &CancellationToken::new(),
        )
    }
}

fn manifest(config: &str, layers: &[&str]) -> Vec<u8> {
    let layers: Vec<String> = layers
        .iter()
        .map(|digest| format!("{{\"mediaType\":\"x\",\"digest\":\"sha256:{digest}\",\"size\":1}}"))
        .collect();
    format!(
        "{{\"schemaVersion\":2,\"config\":{{\"digest\":\"sha256:{config}\",\"size\":1}},\"layers\":[{}]}}",
        layers.join(",")
    )
    .into_bytes()
}

/// An Ollama store with two manifests that share the blob `B` (3000
/// bytes), each with a private blob, and one blob that no manifest names.
fn ollama_store(home: &Home) {
    home.write(
        ".ollama/models/manifests/registry.ollama.ai/library/small/latest",
        &manifest(A, &[B]),
    );
    home.write(
        ".ollama/models/manifests/registry.ollama.ai/library/large/7b",
        &manifest(C, &[B]),
    );
    home.write(&format!(".ollama/models/blobs/sha256-{A}"), &[1; 1000]);
    home.write(&format!(".ollama/models/blobs/sha256-{B}"), &[2; 3000]);
    home.write(&format!(".ollama/models/blobs/sha256-{C}"), &[3; 2000]);
    home.write(&format!(".ollama/models/blobs/sha256-{D}"), &[4; 500]);
    // A partial download is not a blob of the inventory.
    home.write(&format!(".ollama/models/blobs/sha256-{E}-partial"), &[5; 9]);
}

fn entries(inspection: &ModelStoreInspection, index: usize) -> &[ModelEntry] {
    model_entries_for_test(&inspection.stores[index].outcome)
}

#[test]
fn the_rule_has_the_inspection_only_and_each_layout_is_proposed() {
    let registry: ReviewedRules = ReviewedRules::new().unwrap();
    let rule = registry.models().rule();
    assert_eq!(rule.reference.id.as_str(), "models.store-inventory");
    assert_eq!(rule.modes, [RuleMode::Inspection]);
    assert!(
        rule.layouts
            .iter()
            .all(|layout| layout.lifecycle == LifecycleState::Proposed)
    );
}

#[test]
fn two_manifests_with_one_shared_blob_give_the_private_and_shared_figures() {
    let home = Home::new();
    ollama_store(&home);
    let inspection = home.inspect(ProducerProcesses::NotRunning);
    let report = &inspection.stores[0];
    assert_eq!(report.server, ServerState::NotRunning);
    let found = entries(&inspection, 0);
    assert_eq!(found.len(), 2);
    // Path order: `large/7b` before `small/latest`.
    assert_eq!(found[0].name, "registry.ollama.ai/library/large:7b");
    assert_eq!(found[1].name, "registry.ollama.ai/library/small:latest");
    assert_eq!(found[0].private.logical, Bytes::new(2000));
    assert_eq!(found[0].private.blobs, 1);
    assert_eq!(found[1].private.logical, Bytes::new(1000));
    for entry in found {
        assert_eq!(entry.shared.logical, Bytes::new(3000));
        assert_eq!(entry.shared.blobs, 1);
        assert_eq!(entry.blobs_not_measured, 0);
        assert!(entry.shared.allocated.unwrap() >= Bytes::new(3000));
    }
    let StoreOutcome::Read { unreferenced, .. } = &report.outcome else {
        panic!("{:?}", report.outcome);
    };
    assert_eq!(unreferenced.blobs, 1);
    assert_eq!(unreferenced.logical, Bytes::new(500));
    // The hub cache is absent.
    assert_eq!(inspection.stores[1].outcome, StoreOutcome::Absent);
    // The inventory changed nothing.
    assert!(
        home.path
            .join(format!(".ollama/models/blobs/sha256-{D}"))
            .exists()
    );
}

#[test]
fn a_running_server_is_reported() {
    let home = Home::new();
    ollama_store(&home);
    let inspection = home.inspect(ProducerProcesses::Running);
    assert_eq!(inspection.stores[0].server, ServerState::Running);
    assert_eq!(inspection.stores[1].server, ServerState::NotApplicable);
}

#[test]
fn a_store_with_the_second_manifest_tree_or_a_bad_manifest_is_refused() {
    let home = Home::new();
    ollama_store(&home);
    home.write(
        ".ollama/models/manifests-v2/ollama.com/library/small/latest",
        b"x",
    );
    let inspection = home.inspect(ProducerProcesses::NotRunning);
    assert_eq!(
        inspection.stores[0].outcome,
        StoreOutcome::Refused {
            reason: "manifest_layout_unsupported"
        }
    );

    let home = Home::new();
    ollama_store(&home);
    home.write(
        ".ollama/models/manifests/registry.ollama.ai/library/broken/latest",
        b"{\"layers\": [{\"digest\": \"md5:1\"}]}",
    );
    let inspection = home.inspect(ProducerProcesses::NotRunning);
    assert_eq!(
        inspection.stores[0].outcome,
        StoreOutcome::Refused {
            reason: "manifest_not_valid"
        }
    );
}

/// A repository of the hub cache with two revisions that share one blob.
fn hub_repository(home: &Home) -> PathBuf {
    let repository: &str = ".cache/huggingface/hub/models--org--model";
    home.write(&format!("{repository}/blobs/{A}"), &[1; 4000]);
    home.write(&format!("{repository}/blobs/{B}"), &[2; 100]);
    home.write(&format!("{repository}/blobs/{C}"), &[3; 50]);
    home.write(&format!("{repository}/blobs/{D}"), &[4; 7]);
    home.write(&format!("{repository}/blobs/{E}.incomplete"), &[5; 3]);
    let root: PathBuf = home.path.join(repository);
    for (revision, files) in [
        ("r1", [("model.bin", A), ("config.json", B)]),
        ("r2", [("model.bin", A), ("config.json", C)]),
    ] {
        fs::create_dir_all(root.join("snapshots").join(revision)).unwrap();
        for (name, blob) in files {
            symlink(
                format!("../../blobs/{blob}"),
                root.join("snapshots").join(revision).join(name),
            )
            .unwrap();
        }
    }
    home.write(&format!("{repository}/refs/main"), b"r2\n");
    root
}

#[test]
fn each_revision_of_the_hub_cache_has_its_private_and_shared_bytes() {
    let home = Home::new();
    hub_repository(&home);
    let inspection = home.inspect(ProducerProcesses::NotRunning);
    let found = entries(&inspection, 1);
    assert_eq!(found.len(), 2);
    assert_eq!(found[0].name, "models--org--model@r1");
    assert_eq!(found[0].private.logical, Bytes::new(100));
    assert_eq!(found[0].shared.logical, Bytes::new(4000));
    assert_eq!(found[0].refs.len(), 0);
    assert_eq!(found[1].private.logical, Bytes::new(50));
    assert_eq!(found[1].refs, ["main"]);
    let StoreOutcome::Read { unreferenced, .. } = &inspection.stores[1].outcome else {
        panic!();
    };
    assert_eq!(unreferenced.blobs, 1);
    assert_eq!(unreferenced.logical, Bytes::new(7));
}

#[test]
fn a_link_of_a_revision_to_another_place_refuses_the_store() {
    let home = Home::new();
    let root: PathBuf = hub_repository(&home);
    symlink("/etc/hosts", root.join("snapshots/r1/elsewhere")).unwrap();
    let inspection = home.inspect(ProducerProcesses::NotRunning);
    assert_eq!(
        inspection.stores[1].outcome,
        StoreOutcome::Refused {
            reason: "manifest_not_valid"
        }
    );
}

#[test]
fn the_reference_reader_names_the_blobs_of_each_store() {
    let home = Home::new();
    ollama_store(&home);
    let referenced = super::referenced_blobs(&home.path.join(".ollama/models/blobs")).unwrap();
    let names: Vec<String> = referenced
        .iter()
        .map(|name| name.to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        names,
        [
            format!("sha256-{A}"),
            format!("sha256-{B}"),
            format!("sha256-{C}")
        ]
    );
    let root: PathBuf = hub_repository(&home);
    let linked = super::referenced_blobs(&root.join("blobs")).unwrap();
    assert_eq!(linked.len(), 3);
    assert!(!linked.contains(std::ffi::OsStr::new(D)));
    // A directory with neither tree is not a store.
    assert!(super::referenced_blobs(Path::new("/nonexistent/blobs")).is_err());
}
