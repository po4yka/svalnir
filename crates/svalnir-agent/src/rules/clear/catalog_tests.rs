//! Fixture tests of the clear rules of the backlog tasks `RULE-06`,
//! `RULE-07`, `RULE-17`, and `RULE-18`. For each rule: a root with its
//! marker gives its units, a root with no marker (or a unit with no
//! evidence of its producer) is refused, a unit in use is refused, and
//! each kept child stays.
//!
//! Each test makes a home directory in a temporary directory. No test
//! reads a real cache, runs a producer tool, or reads the process table.

use std::fs;
use std::os::unix::fs::{MetadataExt as _, symlink};
use std::path::{Path, PathBuf};

use svalnir_core::id::RuleId;
use svalnir_core::process::Uid;
use svalnir_core::rule::{RuleMode, RuleRegistry as _};
use tempfile::TempDir;

use super::{CLEAR_SPECS, ClearSpec, recheck_unit};
use crate::protection::ProtectedLocations;
use crate::rules::eviction::{DiscoveryHost, EvictionDiscovery, EvictionRequest, RootResult};
use crate::rules::fixture::{FixtureEnvironment, FixtureUse, manual_action_validated};
use crate::rules::model::{DiscoveryLimits, SkipReason};
use crate::rules::projects::UnitRecheck;
use crate::rules::registry::ReviewedRules;
use crate::scan::CancellationToken;

struct Home {
    _directory: TempDir,
    path: PathBuf,
    state: PathBuf,
    principal: Uid,
}

impl Home {
    fn new() -> Self {
        let directory: TempDir = tempfile::tempdir().unwrap();
        let home: PathBuf = fs::canonicalize(directory.path()).unwrap().join("home");
        let state: PathBuf = home.join("Library/Application Support/Svalnir");
        fs::create_dir_all(&state).unwrap();
        let principal: Uid = Uid::new(fs::metadata(&home).unwrap().uid());
        Self {
            _directory: directory,
            path: home,
            state,
            principal,
        }
    }

    fn write(&self, relative: &str, content: &[u8]) -> PathBuf {
        let path: PathBuf = self.path.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        path
    }

    fn directory(&self, relative: &str) {
        fs::create_dir_all(self.path.join(relative)).unwrap();
    }

    fn discover(&self, rule: &str, environment: &FixtureEnvironment) -> EvictionDiscovery {
        let cancel = CancellationToken::new();
        let host: DiscoveryHost = DiscoveryHost {
            principal: self.principal,
            locations: ProtectedLocations::resolve(Some(&self.path), Some(&self.state)),
            user_exclusions: Vec::new(),
            cache_locations: Vec::new(),
            system_root: self.path.join("system"),
            full_disk_access: crate::scan::FullDiskAccess::Unknown,
        };
        let registry: ReviewedRules =
            ReviewedRules::with_fixture_lifecycle(&manual_action_validated()).unwrap();
        let request = EvictionRequest {
            host: &host,
            purpose: &RuleMode::ManualEviction,
            rules: Some(&[RuleId::new(rule).unwrap()]),
            volumes: None,
            known: None,
            limits: DiscoveryLimits::default(),
            cancel: &cancel,
            projects: None,
        };
        if spec(rule).eviction {
            registry.discover_for_eviction(&request, environment)
        } else {
            // A rule with the inspection only is examined by its
            // inspection.
            registry
                .inspect_clear(rule, &request, environment)
                .unwrap()
                .0
        }
    }

    fn manual(&self, rule: &str) -> EvictionDiscovery {
        self.discover(rule, &FixtureEnvironment::days_later(30))
    }
}

fn spec(id: &str) -> &'static ClearSpec {
    CLEAR_SPECS.iter().find(|spec| spec.id == id).unwrap()
}

/// The candidate paths with no blocker, relative to the home directory.
fn candidates(home: &Home, discovery: &EvictionDiscovery) -> Vec<String> {
    let mut paths: Vec<String> = discovery
        .candidates
        .iter()
        .filter(|candidate| candidate.discovered.blockers.is_empty())
        .map(|candidate| {
            candidate
                .candidate
                .candidate
                .path
                .to_path_buf()
                .strip_prefix(&home.path)
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    paths.sort();
    paths
}

/// The reasons of the skipped unit `relative` of the root `root`.
fn skipped(discovery: &EvictionDiscovery, root: &Path, relative: &str) -> Vec<SkipReason> {
    discovery
        .roots
        .iter()
        .filter(|report| report.path.as_deref() == Some(root))
        .find_map(|report| match &report.result {
            RootResult::Examined { skipped, .. } => skipped
                .iter()
                .find(|unit| unit.relative_entry.as_utf8() == Some(relative))
                .map(|unit| unit.reasons.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no skipped unit {relative}: {discovery:?}"))
}

fn root_result<'a>(discovery: &'a EvictionDiscovery, root: &Path) -> &'a RootResult {
    &discovery
        .roots
        .iter()
        .find(|report| report.path.as_deref() == Some(root))
        .unwrap_or_else(|| panic!("no root {}: {discovery:?}", root.display()))
        .result
}

/// Each unit of `rule` in `home` is refused when a process of the user
/// can use it: the use check cannot read a process, so it cannot exclude
/// a use, and each unit is skipped with `unit_use_unknown`.
fn assert_in_use_refused(home: &Home, rule: &str) {
    let environment: FixtureEnvironment = FixtureEnvironment::days_later(30);
    environment.set_use(FixtureUse::Unknown);
    let discovery: EvictionDiscovery = home.discover(rule, &environment);
    assert!(discovery.candidates.is_empty(), "{rule}");
    let refused: bool = discovery.roots.iter().any(|report| match &report.result {
        RootResult::Examined { skipped, .. } => skipped
            .iter()
            .any(|unit| unit.reasons == [SkipReason::UnitUseUnknown]),
        _ => false,
    });
    assert!(refused, "{rule}: {discovery:?}");
}

// ---------------------------------------------------------------------
// The declarations
// ---------------------------------------------------------------------

#[test]
fn each_new_clear_rule_is_proposed_and_manual_only() {
    let registry: ReviewedRules = ReviewedRules::new().unwrap();
    for id in [
        "npm.npx-cache",
        "playwright.browsers",
        "node-gyp.headers",
        "electron.download-cache",
        "firebase.emulators",
        "corepack.cache",
        "poetry.artifacts",
        "conda.package-archives",
        "pyenv.download-cache",
        "pre-commit.repositories",
        "models.unreferenced-blobs",
        "claude-code.scratch",
        "lima.download-cache",
        "colima.download-cache",
        "sccache.cache",
        "julia.compiled",
    ] {
        let rule = registry.clear_rule(id).unwrap().rule();
        assert!(!rule.modes.contains(&RuleMode::AutomaticEviction), "{id}");
        assert!(
            rule.layouts
                .iter()
                .all(|layout| layout.lifecycle == svalnir_core::rule::LifecycleState::Proposed),
            "{id}"
        );
        assert_eq!(
            rule.modes.contains(&RuleMode::ManualEviction),
            id != "pre-commit.repositories",
            "{id}"
        );
        assert!(
            registry
                .rules()
                .iter()
                .any(|known| known.reference.id.as_str() == id)
        );
    }
    // Only the scratch files of a tool have the minimum age of a week.
    for spec in CLEAR_SPECS {
        let week: bool = spec.minimum_age == super::QUIET_WEEK;
        assert_eq!(week, spec.id == "claude-code.scratch", "{}", spec.id);
    }
}

// ---------------------------------------------------------------------
// RULE-06: JavaScript, TypeScript, and web tool caches
// ---------------------------------------------------------------------

#[test]
fn npx_clears_its_installs_and_keeps_the_content_cache() {
    let home = Home::new();
    home.write(".npm/_npx/0123456789abcdef/package.json", b"{\"_npx\":{}}");
    home.write(".npm/_npx/0123456789abcdef/node_modules/a/index.js", b"1;");
    home.write(".npm/_npx/notes/readme.txt", b"x");
    home.write(".npm/_cacache/index-v5/aa/bb", b"index");
    home.write(".npm/_logs/debug.log", b"log");
    let root: PathBuf = home.path.join(".npm/_npx");
    let discovery = home.manual("npm.npx-cache");
    assert_eq!(
        candidates(&home, &discovery),
        [".npm/_npx/0123456789abcdef"]
    );
    assert_eq!(
        skipped(&discovery, &root, "notes"),
        [SkipReason::ProtectedData]
    );
    assert_in_use_refused(&home, "npm.npx-cache");
    // With no content cache beside it, the root is not the cache of npm.
    fs::remove_dir_all(home.path.join(".npm/_cacache")).unwrap();
    let discovery = home.manual("npm.npx-cache");
    assert_eq!(
        *root_result(&discovery, &root),
        RootResult::Refused("clear_root_unmarked")
    );
}

/// A Playwright cache with two builds that an installation needs, one
/// that no installation needs, and a dead link.
fn playwright_home() -> (Home, PathBuf) {
    let home = Home::new();
    let cache: &str = "Library/Caches/ms-playwright";
    for build in [
        "chromium-1200",
        "chromium_headless_shell-1200",
        "webkit-2100",
        "chromium-1100",
    ] {
        home.write(&format!("{cache}/{build}/INSTALLATION_COMPLETE"), b"");
    }
    home.write(&format!("{cache}/__dirlock"), b"");
    // The browser profile of a tool and a build that did not complete are
    // not complete browser builds.
    home.write(
        &format!("{cache}/mcp-chrome-abc/Default/Cookies"),
        b"cookies",
    );
    home.write(&format!("{cache}/firefox-1500/firefox/Nightly.app"), b"app");
    let package: PathBuf = home.path.join("Code/app/node_modules/playwright-core");
    home.write(
        "Code/app/node_modules/playwright-core/browsers.json",
        br#"{"browsers":[
            {"name":"chromium","revision":"1200"},
            {"name":"chromium-headless-shell","revision":"1200"},
            {"name":"webkit","revision":"2090","revisionOverrides":{"mac14":"2100"}}
        ]}"#,
    );
    home.write(
        &format!("{cache}/.links/a1"),
        package.to_str().unwrap().as_bytes(),
    );
    home.write(
        &format!("{cache}/.links/b2"),
        home.path
            .join("Code/gone/node_modules/playwright-core")
            .to_str()
            .unwrap()
            .as_bytes(),
    );
    let root: PathBuf = home.path.join(cache);
    (home, root)
}

#[test]
fn playwright_keeps_each_build_that_a_linked_installation_needs() {
    let (home, root) = playwright_home();
    let discovery = home.manual("playwright.browsers");
    assert_eq!(
        candidates(&home, &discovery),
        ["Library/Caches/ms-playwright/chromium-1100"]
    );
    for kept in [
        "chromium-1200",
        "chromium_headless_shell-1200",
        "webkit-2100",
        ".links",
        "__dirlock",
        "mcp-chrome-abc",
        "firefox-1500",
    ] {
        assert_eq!(
            skipped(&discovery, &root, kept),
            [SkipReason::ProtectedData],
            "{kept}"
        );
    }
    assert_in_use_refused(&home, "playwright.browsers");
    // A `browsers.json` that cannot be read keeps each build.
    home.write("Code/app/node_modules/playwright-core/browsers.json", b"{");
    assert_eq!(
        candidates(&home, &home.manual("playwright.browsers")).len(),
        0
    );
    // With no `.links`, the root is not the cache of Playwright.
    fs::remove_dir_all(root.join(".links")).unwrap();
    let discovery = home.manual("playwright.browsers");
    assert_eq!(
        *root_result(&discovery, &root),
        RootResult::Refused("clear_root_unmarked")
    );
}

#[test]
fn node_gyp_electron_firebase_and_corepack_need_the_evidence_of_their_producer() {
    let home = Home::new();
    home.write("Library/Caches/node-gyp/22.11.0/installVersion", b"11");
    home.write("Library/Caches/node-gyp/22.11.0/include/node/node.h", b"//");
    home.write("Library/Caches/node-gyp/notes/a.txt", b"x");
    let hash: String = "a".repeat(64);
    home.write(
        &format!("Library/Caches/electron/{hash}/electron-v33.0.0-darwin-arm64.zip"),
        b"zip",
    );
    home.write("Library/Caches/electron/mine/app.zip", b"zip");
    home.write(
        ".cache/firebase/emulators/cloud-firestore-emulator-v1.22.0.jar",
        b"jar",
    );
    home.write(
        ".cache/firebase/emulators/ui-v1.15.0/index.html",
        b"<html/>",
    );
    home.write(".cache/firebase/emulators/export/data.json", b"{}");
    home.write(".cache/node/corepack/v1/pnpm/9.15.0/.corepack", b"{}");
    home.write(".cache/node/corepack/v1/pnpm/9.15.0/bin/pnpm.cjs", b"//");
    home.write(".cache/node/corepack/v1/pnpm/partial/bin/pnpm.cjs", b"//");
    home.write(".cache/node/corepack/lastKnownGood.json", b"{}");
    for (rule, expected, root, refused) in [
        (
            "node-gyp.headers",
            vec!["Library/Caches/node-gyp/22.11.0"],
            "Library/Caches/node-gyp",
            "notes",
        ),
        (
            "electron.download-cache",
            vec![format!("Library/Caches/electron/{hash}").leak() as &str],
            "Library/Caches/electron",
            "mine",
        ),
        (
            "firebase.emulators",
            vec![
                ".cache/firebase/emulators/cloud-firestore-emulator-v1.22.0.jar",
                ".cache/firebase/emulators/ui-v1.15.0",
            ],
            ".cache/firebase/emulators",
            "export",
        ),
        (
            "corepack.cache",
            vec![".cache/node/corepack/v1/pnpm/9.15.0"],
            ".cache/node/corepack/v1/pnpm",
            "partial",
        ),
    ] {
        let discovery = home.manual(rule);
        assert_eq!(candidates(&home, &discovery), expected, "{rule}");
        assert_eq!(
            skipped(&discovery, &home.path.join(root), refused),
            [SkipReason::ProtectedData],
            "{rule}"
        );
        assert_in_use_refused(&home, rule);
    }
    assert!(
        home.path
            .join(".cache/node/corepack/lastKnownGood.json")
            .exists()
    );
}

// ---------------------------------------------------------------------
// RULE-07: Python tool caches
// ---------------------------------------------------------------------

#[test]
fn poetry_clears_the_artifacts_and_keeps_the_environments() {
    let home = Home::new();
    let base: &str = "Library/Caches/pypoetry";
    home.write(
        &format!("{base}/artifacts/0a/1b/2c/abc/requests-2.32.0-py3-none-any.whl"),
        b"whl",
    );
    home.write(&format!("{base}/cache/repositories/PyPI/_http/x"), b"x");
    home.write(
        &format!("{base}/virtualenvs/app-py3.12/pyvenv.cfg"),
        b"home = x",
    );
    let discovery = home.manual("poetry.artifacts");
    assert_eq!(
        candidates(&home, &discovery),
        ["Library/Caches/pypoetry/artifacts/0a"]
    );
    assert_in_use_refused(&home, "poetry.artifacts");
    fs::remove_dir_all(home.path.join(format!("{base}/cache"))).unwrap();
    let discovery = home.manual("poetry.artifacts");
    assert_eq!(
        *root_result(&discovery, &home.path.join(format!("{base}/artifacts"))),
        RootResult::Refused("clear_root_unmarked")
    );
}

#[test]
fn conda_clears_the_package_archives_only() {
    let home = Home::new();
    home.write(
        "miniforge3/pkgs/urls.txt",
        b"https://conda.anaconda.org/conda-forge/osx-arm64/numpy-2.1.0-py312_0.conda\n\
          https://conda.anaconda.org/conda-forge/osx-arm64/zlib-1.3-h0.tar.bz2\n\
          file:///Users/a/build/local-1.0-0.conda\n",
    );
    // An archive from a local file can be its only copy.
    home.write("miniforge3/pkgs/local-1.0-0.conda", b"archive");
    home.write("miniforge3/pkgs/numpy-2.1.0-py312_0.conda", b"archive");
    home.write("miniforge3/pkgs/zlib-1.3-h0.tar.bz2", b"archive");
    home.write("miniforge3/pkgs/numpy-2.1.0-py312_0/info/index.json", b"{}");
    home.write("miniforge3/pkgs/cache/abc.json", b"{}");
    home.write("miniforge3/envs/app/bin/python", b"#!");
    let root: PathBuf = home.path.join("miniforge3/pkgs");
    let discovery = home.manual("conda.package-archives");
    assert_eq!(
        candidates(&home, &discovery),
        [
            "miniforge3/pkgs/numpy-2.1.0-py312_0.conda",
            "miniforge3/pkgs/zlib-1.3-h0.tar.bz2"
        ]
    );
    // The extracted package directory stays: an environment can link it.
    assert_eq!(
        skipped(&discovery, &root, "numpy-2.1.0-py312_0"),
        [SkipReason::UnsupportedLayout]
    );
    assert_eq!(
        skipped(&discovery, &root, "local-1.0-0.conda"),
        [SkipReason::ProtectedData]
    );
    for kept in ["urls.txt", "cache"] {
        assert_eq!(
            skipped(&discovery, &root, kept),
            [SkipReason::ProtectedData],
            "{kept}"
        );
    }
    assert_in_use_refused(&home, "conda.package-archives");
    // An archive that an environment shares with a hard link is refused.
    fs::hard_link(
        root.join("zlib-1.3-h0.tar.bz2"),
        home.path.join("miniforge3/envs/app/zlib.tar.bz2"),
    )
    .unwrap();
    assert_eq!(
        skipped(
            &home.manual("conda.package-archives"),
            &root,
            "zlib-1.3-h0.tar.bz2"
        ),
        [SkipReason::HardLinked]
    );
    fs::remove_file(root.join("urls.txt")).unwrap();
    assert_eq!(
        *root_result(&home.manual("conda.package-archives"), &root),
        RootResult::Refused("clear_root_unmarked")
    );
}

#[test]
fn pyenv_clears_the_source_archives() {
    let home = Home::new();
    home.write(".pyenv/cache/Python-3.13.1.tar.xz", b"tar");
    home.write(".pyenv/cache/patches/a.patch", b"x");
    home.directory(".pyenv/versions/3.13.1/bin");
    let discovery = home.manual("pyenv.download-cache");
    assert_eq!(
        candidates(&home, &discovery),
        [".pyenv/cache/Python-3.13.1.tar.xz"]
    );
    assert_eq!(
        skipped(&discovery, &home.path.join(".pyenv/cache"), "patches"),
        [SkipReason::UnsupportedLayout]
    );
    assert_in_use_refused(&home, "pyenv.download-cache");
    fs::remove_dir_all(home.path.join(".pyenv/versions")).unwrap();
    assert_eq!(
        *root_result(
            &home.manual("pyenv.download-cache"),
            &home.path.join(".pyenv/cache")
        ),
        RootResult::Refused("clear_root_unmarked")
    );
}

#[test]
fn a_hook_repository_of_pre_commit_is_refused_by_the_repository_check() {
    let home = Home::new();
    home.write(".cache/pre-commit/db.db", b"sqlite");
    home.write(".cache/pre-commit/README", b"maintained by pre-commit");
    home.write(
        ".cache/pre-commit/repoabc123/.git/HEAD",
        b"ref: refs/heads/main\n",
    );
    home.write(".cache/pre-commit/repoabc123/.pre-commit-hooks.yaml", b"[]");
    let root: PathBuf = home.path.join(".cache/pre-commit");
    let discovery = home.manual("pre-commit.repositories");
    assert_eq!(candidates(&home, &discovery).len(), 0);
    assert_eq!(
        skipped(&discovery, &root, "repoabc123"),
        [SkipReason::NestedRepository]
    );
    for kept in ["db.db", "README"] {
        assert_eq!(
            skipped(&discovery, &root, kept),
            [SkipReason::ProtectedData],
            "{kept}"
        );
    }
    // A manual eviction never examines the rule, also with a fixture
    // lifecycle state: it has no manual mode.
    let cancel = CancellationToken::new();
    let host: DiscoveryHost = DiscoveryHost {
        principal: home.principal,
        locations: ProtectedLocations::resolve(Some(&home.path), Some(&home.state)),
        user_exclusions: Vec::new(),
        cache_locations: Vec::new(),
        system_root: home.path.join("system"),
        full_disk_access: crate::scan::FullDiskAccess::Unknown,
    };
    let registry: ReviewedRules =
        ReviewedRules::with_fixture_lifecycle(&manual_action_validated()).unwrap();
    let eviction: EvictionDiscovery = registry.discover_for_eviction(
        &EvictionRequest {
            host: &host,
            purpose: &RuleMode::ManualEviction,
            rules: Some(&[RuleId::new("pre-commit.repositories").unwrap()]),
            volumes: None,
            known: None,
            limits: DiscoveryLimits::default(),
            cancel: &cancel,
            projects: None,
        },
        &FixtureEnvironment::days_later(30),
    );
    assert_eq!(eviction.candidates.len(), 0);
    assert!(eviction.roots.is_empty(), "{:?}", eviction.roots);
}

// ---------------------------------------------------------------------
// RULE-17: blobs that no manifest names
// ---------------------------------------------------------------------

#[test]
fn a_model_blob_that_no_manifest_names_is_a_unit() {
    let home = Home::new();
    let named: String = format!("sha256-{}", "a".repeat(64));
    let orphan: String = format!("sha256-{}", "b".repeat(64));
    let partial: String = format!("sha256-{}-partial", "c".repeat(64));
    home.write(
        ".ollama/models/manifests/registry.ollama.ai/library/m/latest",
        format!(
            "{{\"config\":{{\"digest\":\"sha256:{}\"}},\"layers\":[]}}",
            "a".repeat(64)
        )
        .as_bytes(),
    );
    for name in [&named, &orphan, &partial] {
        home.write(&format!(".ollama/models/blobs/{name}"), b"blob");
    }
    let root: PathBuf = home.path.join(".ollama/models/blobs");
    let discovery = home.manual("models.unreferenced-blobs");
    assert_eq!(
        candidates(&home, &discovery),
        [format!(".ollama/models/blobs/{orphan}")]
    );
    assert_eq!(
        skipped(&discovery, &root, &named),
        [SkipReason::ProtectedData]
    );
    assert_eq!(
        skipped(&discovery, &root, &partial),
        [SkipReason::ProtectedData]
    );
    assert_in_use_refused(&home, "models.unreferenced-blobs");
    // A running server refuses each unit.
    let environment: FixtureEnvironment = FixtureEnvironment::days_later(30);
    environment.set_producer(crate::rules::xcode::ProducerProcesses::Running);
    let discovery = home.discover("models.unreferenced-blobs", &environment);
    assert_eq!(
        discovery.candidates[0].discovered.blockers,
        [SkipReason::ActiveProducer]
    );
    // A manifest that names the blob after the plan refuses its step.
    let unit: PathBuf = root.join(&orphan);
    let check = || {
        recheck_unit(
            &super::MODEL_UNREFERENCED_BLOBS,
            home.principal,
            &root,
            &unit,
            &[],
        )
    };
    assert_eq!(check(), UnitRecheck::Passed);
    home.write(
        ".ollama/models/manifests/registry.ollama.ai/library/n/latest",
        format!(
            "{{\"config\":{{\"digest\":\"sha256:{}\"}},\"layers\":[]}}",
            "b".repeat(64)
        )
        .as_bytes(),
    );
    assert_eq!(check(), UnitRecheck::Refused("protected_child"));
    // The second manifest tree of a newer Ollama keeps each blob, also a
    // blob that no manifest of `manifests` names.
    fs::remove_file(
        home.path
            .join(".ollama/models/manifests/registry.ollama.ai/library/n/latest"),
    )
    .unwrap();
    assert_eq!(check(), UnitRecheck::Passed);
    home.write(
        ".ollama/models/manifests-v2/ollama.com/library/n/latest",
        b"x",
    );
    assert_eq!(check(), UnitRecheck::Refused("protected_child"));
    let discovery = home.manual("models.unreferenced-blobs");
    assert_eq!(discovery.candidates.len(), 0);
    assert_eq!(
        skipped(&discovery, &root, &orphan),
        [SkipReason::ProtectedData]
    );
}

#[test]
fn a_hub_blob_that_no_revision_links_is_a_unit() {
    let home = Home::new();
    let repository: &str = ".cache/huggingface/hub/models--org--m";
    let linked: String = "1".repeat(40);
    let orphan: String = "2".repeat(64);
    home.write(&format!("{repository}/blobs/{linked}"), b"x");
    home.write(&format!("{repository}/blobs/{orphan}"), b"y");
    home.directory(&format!("{repository}/snapshots/abc"));
    symlink(
        format!("../../blobs/{linked}"),
        home.path
            .join(format!("{repository}/snapshots/abc/config.json")),
    )
    .unwrap();
    let discovery = home.manual("models.unreferenced-blobs");
    assert_eq!(
        candidates(&home, &discovery),
        [format!("{repository}/blobs/{orphan}")]
    );
    // With no `snapshots` beside it, the directory is not a store.
    fs::remove_dir_all(home.path.join(format!("{repository}/snapshots"))).unwrap();
    assert_eq!(
        *root_result(
            &home.manual("models.unreferenced-blobs"),
            &home.path.join(format!("{repository}/blobs"))
        ),
        RootResult::Refused("clear_root_unmarked")
    );
}

// ---------------------------------------------------------------------
// RULE-18: scratch files of coding-agent tools
// ---------------------------------------------------------------------

/// Sets the modification time of `path` to `days` days before the clock
/// of [`FixtureEnvironment::days_later`] with 30 days.
fn age(path: &Path, days: u64) {
    let modified =
        std::time::SystemTime::now() + std::time::Duration::from_secs((30 - days) * 24 * 3600);
    fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(modified)
        .unwrap();
}

#[test]
fn only_aged_scratch_files_of_claude_code_are_units_and_each_kept_child_stays() {
    let home = Home::new();
    // The kept data of the tool folder: transcripts, memory, settings,
    // credentials, instructions, plans, and checkpoints.
    let kept: [&str; 7] = [
        ".claude/projects/-Users-a-app/session.jsonl",
        ".claude/projects/-Users-a-app/memory/notes.md",
        ".claude/settings.json",
        ".claude/.credentials.json",
        ".claude/CLAUDE.md",
        ".claude/plans/plan.md",
        ".claude/file-history/s1/a.txt",
    ];
    for path in kept {
        home.write(path, b"keep");
    }
    let old_debug: PathBuf = home.write(".claude/debug/s1.txt", b"log");
    let new_debug: PathBuf = home.write(".claude/debug/s2.txt", b"log");
    let snapshot: PathBuf = home.write(".claude/shell-snapshots/snapshot-zsh-1.sh", b"x");
    let paste: PathBuf = home.write(".claude/paste-cache/abc.txt", b"paste");
    home.write(".claude/debug/sub/x.txt", b"x");
    symlink(&new_debug, home.path.join(".claude/debug/latest")).unwrap();
    age(&old_debug, 10);
    age(&new_debug, 2);
    age(&snapshot, 8);
    age(&paste, 9);
    let discovery = home.manual("claude-code.scratch");
    assert_eq!(
        candidates(&home, &discovery),
        [
            ".claude/debug/s1.txt",
            ".claude/paste-cache/abc.txt",
            ".claude/shell-snapshots/snapshot-zsh-1.sh"
        ]
    );
    let debug: PathBuf = home.path.join(".claude/debug");
    assert_eq!(
        skipped(&discovery, &debug, "latest"),
        [SkipReason::ProtectedData]
    );
    assert_eq!(
        skipped(&discovery, &debug, "sub"),
        [SkipReason::UnsupportedLayout]
    );
    let blocked = discovery
        .candidates
        .iter()
        .find(|candidate| candidate.candidate.candidate.path.to_path_buf() == new_debug)
        .unwrap();
    assert_eq!(
        blocked.discovered.blockers,
        [SkipReason::RetentionNotElapsed]
    );
    // No unit is below a kept path.
    for path in kept {
        let kept_path: PathBuf = home.path.join(path);
        assert!(discovery.candidates.iter().all(|candidate| {
            !kept_path.starts_with(candidate.candidate.candidate.path.to_path_buf())
        }));
        assert!(kept_path.exists());
    }
    assert_in_use_refused(&home, "claude-code.scratch");
    // With no `projects` beside it, the folder is not the folder of Claude
    // Code.
    fs::remove_dir_all(home.path.join(".claude/projects")).unwrap();
    assert_eq!(
        *root_result(&home.manual("claude-code.scratch"), &debug),
        RootResult::Refused("clear_root_unmarked")
    );
}

#[test]
fn each_rule_of_the_jvm_android_and_dart_caches_is_proposed_and_manual_only() {
    let registry: ReviewedRules = ReviewedRules::new().unwrap();
    for id in [
        "gradle.jdks",
        "android.build-cache",
        "dart.pub-cache",
        "coursier.cache",
        "ivy.cache",
    ] {
        let rule = registry.clear_rule(id).unwrap().rule();
        assert!(!rule.modes.contains(&RuleMode::AutomaticEviction), "{id}");
        assert!(rule.modes.contains(&RuleMode::ManualEviction), "{id}");
        assert!(
            rule.layouts
                .iter()
                .all(|layout| layout.lifecycle == svalnir_core::rule::LifecycleState::Proposed),
            "{id}"
        );
    }
}

#[test]
fn gradle_jdks_clears_only_a_complete_jdk_and_keeps_the_other_folders() {
    let home = Home::new();
    home.write(
        ".gradle/jdks/adoptium-17-aarch64-os_x.2/provisioned.ok",
        b"",
    );
    home.write(".gradle/jdks/adoptium-17-aarch64-os_x.2/bin/java", b"j");
    home.write(".gradle/jdks/adoptium-21-aarch64-os_x.2/bin/java", b"j");
    home.write(".gradle/jdks/adoptium-17-aarch64-os_x.2.lock", b"");
    home.write(".gradle/caches/modules-2/a", b"a");
    let root: PathBuf = home.path.join(".gradle/jdks");
    let discovery = home.manual("gradle.jdks");
    assert_eq!(
        candidates(&home, &discovery),
        [".gradle/jdks/adoptium-17-aarch64-os_x.2"]
    );
    assert_eq!(
        skipped(&discovery, &root, "adoptium-21-aarch64-os_x.2"),
        [SkipReason::ProtectedData]
    );
    assert_eq!(
        skipped(&discovery, &root, "adoptium-17-aarch64-os_x.2.lock"),
        [SkipReason::UnsupportedLayout]
    );
    assert_in_use_refused(&home, "gradle.jdks");
}

#[test]
fn the_android_build_cache_clears_only_an_entry_with_its_inputs() {
    let home = Home::new();
    home.write(".android/build-cache/0a1b/inputs", b"in");
    home.write(".android/build-cache/0a1b/output/classes.jar", b"c");
    home.write(".android/build-cache/notes/readme.txt", b"x");
    home.write(".android/adbkey", b"key");
    let root: PathBuf = home.path.join(".android/build-cache");
    let discovery = home.manual("android.build-cache");
    assert_eq!(candidates(&home, &discovery), [".android/build-cache/0a1b"]);
    assert_eq!(
        skipped(&discovery, &root, "notes"),
        [SkipReason::ProtectedData]
    );
    assert!(home.path.join(".android/adbkey").exists());
    assert_in_use_refused(&home, "android.build-cache");
}

#[test]
fn the_pub_cache_clears_hosted_package_versions_and_keeps_its_listing_cache() {
    let home = Home::new();
    home.write(
        ".pub-cache/hosted/pub.dev/path-1.9.0/pubspec.yaml",
        b"name: path\n",
    );
    home.write(".pub-cache/hosted/pub.dev/path-1.9.0/lib/path.dart", b"x");
    home.write(".pub-cache/hosted/pub.dev/.cache/path-versions.json", b"{}");
    home.write(".pub-cache/hosted/pub.dev/partial-1.0.0/lib/a.dart", b"x");
    home.write(".pub-cache/git/repo-abc/pubspec.yaml", b"name: repo\n");
    let root: PathBuf = home.path.join(".pub-cache/hosted/pub.dev");
    let discovery = home.manual("dart.pub-cache");
    assert_eq!(
        candidates(&home, &discovery),
        [".pub-cache/hosted/pub.dev/path-1.9.0"]
    );
    assert_eq!(
        skipped(&discovery, &root, ".cache"),
        [SkipReason::ProtectedData]
    );
    assert_eq!(
        skipped(&discovery, &root, "partial-1.0.0"),
        [SkipReason::ProtectedData]
    );
    assert_in_use_refused(&home, "dart.pub-cache");
}

#[test]
fn the_coursier_cache_needs_a_protocol_directory() {
    let home = Home::new();
    home.write(
        "Library/Caches/Coursier/v1/https/repo1.maven.org/maven2/a/a.jar",
        b"jar",
    );
    home.write("Library/Caches/Coursier/v1/.structure.lock", b"");
    let root: PathBuf = home.path.join("Library/Caches/Coursier/v1");
    let discovery = home.manual("coursier.cache");
    assert_eq!(
        candidates(&home, &discovery),
        ["Library/Caches/Coursier/v1/https"]
    );
    assert_in_use_refused(&home, "coursier.cache");
    fs::remove_dir_all(root.join("https")).unwrap();
    home.write("Library/Caches/Coursier/v1/other/file", b"x");
    let discovery = home.manual("coursier.cache");
    assert_eq!(
        *root_result(&discovery, &root),
        RootResult::Refused("clear_root_unmarked")
    );
}

#[test]
fn the_ivy_cache_needs_a_resolved_descriptor_and_keeps_the_local_modules() {
    let home = Home::new();
    home.write(".ivy2/cache/org.example/lib/jars/lib-1.0.jar", b"jar");
    home.write(".ivy2/local/org.mine/tool/1.0/ivys/ivy.xml", b"<ivy/>");
    let root: PathBuf = home.path.join(".ivy2/cache");
    let discovery = home.manual("ivy.cache");
    assert_eq!(
        *root_result(&discovery, &root),
        RootResult::Refused("clear_root_unmarked")
    );
    home.write(
        ".ivy2/cache/resolved-org.mine-tool-1.0.xml",
        b"<ivy-module/>",
    );
    let discovery = home.manual("ivy.cache");
    assert_eq!(candidates(&home, &discovery), [".ivy2/cache/org.example"]);
    assert_eq!(
        skipped(&discovery, &root, "resolved-org.mine-tool-1.0.xml"),
        [SkipReason::UnsupportedLayout]
    );
    assert_in_use_refused(&home, "ivy.cache");
}

fn assert_running_producer_blocks(home: &Home, rule: &str, units: usize) {
    let environment: FixtureEnvironment = FixtureEnvironment::days_later(30);
    environment.set_producer(crate::rules::xcode::ProducerProcesses::Running);
    let discovery: EvictionDiscovery = home.discover(rule, &environment);
    assert_eq!(discovery.candidates.len(), units, "{rule}");
    for candidate in &discovery.candidates {
        assert_eq!(
            candidate.discovered.blockers,
            [SkipReason::ActiveProducer],
            "{rule}"
        );
    }
}

#[test]
fn only_the_listed_cache_directories_of_an_electron_application_are_units() {
    let home = Home::new();
    let data = "Library/Application Support/Slack";
    home.write(&format!("{data}/Local State"), b"{}");
    for cache in [
        "Cache/Cache_Data/f_0001",
        "Code Cache/js/index",
        "GPUCache/data_0",
    ] {
        home.write(&format!("{data}/{cache}"), b"c");
    }
    for kept in [
        "Cookies",
        "Local Storage/leveldb/000003.log",
        "IndexedDB/https_app.slack.com_0.indexeddb.leveldb/LOG",
        "Service Worker/CacheStorage/x",
        "Preferences",
    ] {
        home.write(&format!("{data}/{kept}"), b"k");
    }
    let root: PathBuf = home.path.join(data);
    let discovery = home.manual("electron.http-caches");
    assert_eq!(
        candidates(&home, &discovery),
        [
            format!("{data}/Cache"),
            format!("{data}/Code Cache"),
            format!("{data}/GPUCache"),
        ]
    );
    for kept in ["Local Storage", "IndexedDB", "Service Worker"] {
        assert_eq!(
            skipped(&discovery, &root, kept),
            [SkipReason::ProtectedData],
            "{kept}"
        );
    }
    assert_eq!(
        skipped(&discovery, &root, "Cookies"),
        [SkipReason::UnsupportedLayout]
    );
    assert_running_producer_blocks(&home, "electron.http-caches", 3);
    assert_in_use_refused(&home, "electron.http-caches");
    fs::remove_file(root.join("Local State")).unwrap();
    let discovery = home.manual("electron.http-caches");
    assert_eq!(
        *root_result(&discovery, &root),
        RootResult::Refused("clear_root_unmarked")
    );
}

#[test]
fn a_browser_profile_is_never_a_root_of_the_electron_rule() {
    for root in spec("electron.http-caches").roots {
        for browser in [
            "Google",
            "Chrome",
            "Chromium",
            "BraveSoftware",
            "Microsoft Edge",
            "Arc",
            "Vivaldi",
            "Firefox",
            "Safari",
        ] {
            assert!(!root.contains(browser), "{root}");
        }
    }
}

#[test]
fn the_caches_of_an_editor_are_units_and_its_user_data_stays() {
    let home = Home::new();
    let data = "Library/Application Support/Code";
    home.write(&format!("{data}/User/settings.json"), b"{}");
    home.write(
        &format!("{data}/User/workspaceStorage/abc/workspace.json"),
        b"{}",
    );
    home.write(&format!("{data}/CachedData/1a2b/chrome/js/x"), b"c");
    home.write(
        &format!("{data}/CachedExtensionVSIXs/ms-python.python"),
        b"v",
    );
    home.write(&format!("{data}/Backups/1/file"), b"unsaved");
    home.write(&format!("{data}/logs/20261205/main.log"), b"l");
    let root: PathBuf = home.path.join(data);
    let discovery = home.manual("editor.caches");
    assert_eq!(
        candidates(&home, &discovery),
        [
            format!("{data}/CachedData"),
            format!("{data}/CachedExtensionVSIXs"),
        ]
    );
    for kept in ["User", "Backups", "logs"] {
        assert_eq!(
            skipped(&discovery, &root, kept),
            [SkipReason::ProtectedData],
            "{kept}"
        );
    }
    assert_running_producer_blocks(&home, "editor.caches", 2);
    assert_in_use_refused(&home, "editor.caches");
    fs::remove_dir_all(root.join("User")).unwrap();
    let discovery = home.manual("editor.caches");
    assert_eq!(
        *root_result(&discovery, &root),
        RootResult::Refused("clear_root_unmarked")
    );
}

#[test]
fn the_electron_and_editor_rules_are_proposed_and_manual_only() {
    let registry: ReviewedRules = ReviewedRules::new().unwrap();
    for id in ["electron.http-caches", "editor.caches"] {
        let rule = registry.clear_rule(id).unwrap().rule();
        assert!(!rule.modes.contains(&RuleMode::AutomaticEviction), "{id}");
        assert!(rule.modes.contains(&RuleMode::ManualEviction), "{id}");
    }
}

#[test]
fn the_workspace_storage_of_an_editor_lists_each_entry_with_its_folder_state() {
    let home = Home::new();
    let storage = "Library/Application Support/Code/User/workspaceStorage";
    home.directory("Library/Application Support/Code/User/globalStorage");
    home.directory("Projects/present");
    let present: String = format!("file://{}", home.path.join("Projects/present").display());
    let absent: String = format!("file://{}", home.path.join("Projects/gone").display());
    home.write(
        &format!("{storage}/a1/workspace.json"),
        format!(r#"{{"folder": "{present}"}}"#).as_bytes(),
    );
    home.write(&format!("{storage}/a1/state.vscdb"), b"s");
    home.write(
        &format!("{storage}/b2/workspace.json"),
        format!(r#"{{"folder": "{absent}"}}"#).as_bytes(),
    );
    home.write(
        &format!("{storage}/c3/workspace.json"),
        br#"{"folder": "vscode-remote://ssh-remote%2Bhost/home/user/gone"}"#,
    );
    home.write(&format!("{storage}/d4/state.vscdb"), b"no record");
    let root: PathBuf = home.path.join(storage);
    let discovery = home.manual("editor.workspace-storage");
    assert_eq!(
        candidates(&home, &discovery),
        [
            format!("{storage}/a1"),
            format!("{storage}/b2"),
            format!("{storage}/c3"),
        ]
    );
    assert_eq!(skipped(&discovery, &root, "d4").len(), 1);
    let states: Vec<super::FolderState> = ["a1", "b2", "c3"]
        .iter()
        .map(|entry| super::workspace_folder(&root.join(entry)).state)
        .collect();
    assert_eq!(
        states,
        [
            super::FolderState::Present,
            super::FolderState::Absent,
            super::FolderState::NotChecked,
        ]
    );
    fs::remove_dir_all(
        home.path
            .join("Library/Application Support/Code/User/globalStorage"),
    )
    .unwrap();
    let discovery = home.manual("editor.workspace-storage");
    assert_eq!(
        *root_result(&discovery, &root),
        RootResult::Refused("clear_root_unmarked")
    );
}

#[test]
fn the_workspace_storage_rule_has_the_inspection_mode_only() {
    let registry: ReviewedRules = ReviewedRules::new().unwrap();
    let rule = registry
        .clear_rule("editor.workspace-storage")
        .unwrap()
        .rule();
    assert_eq!(rule.modes, [RuleMode::Inspection]);
    assert!(super::is_inspection_only(spec("editor.workspace-storage")));
}

#[test]
fn the_composer_files_cache_clears_package_archives_and_keeps_its_other_caches() {
    let home = Home::new();
    let cache = "Library/Caches/composer";
    home.write(
        &format!("{cache}/repo/https---repo.packagist.org/p2.json"),
        b"{}",
    );
    home.write(&format!("{cache}/vcs/github.com-acme-lib.git/HEAD"), b"ref");
    home.write(&format!("{cache}/files/monolog/monolog/0123abcd.zip"), b"z");
    home.write(&format!("{cache}/files/symfony/console/4567ef01.zip"), b"z");
    home.write(&format!("{cache}/files/.htaccess"), b"deny");
    let root: PathBuf = home.path.join(format!("{cache}/files"));
    let discovery = home.manual("composer.files");
    assert_eq!(
        candidates(&home, &discovery),
        [
            format!("{cache}/files/monolog"),
            format!("{cache}/files/symfony"),
        ]
    );
    assert_eq!(
        skipped(&discovery, &root, ".htaccess"),
        [SkipReason::UnsupportedLayout]
    );
    assert_running_producer_blocks(&home, "composer.files", 2);
    assert_in_use_refused(&home, "composer.files");
    fs::remove_dir_all(home.path.join(format!("{cache}/repo"))).unwrap();
    let discovery = home.manual("composer.files");
    assert_eq!(
        *root_result(&discovery, &root),
        RootResult::Refused("clear_root_unmarked")
    );
}

#[test]
fn the_cabal_package_cache_clears_package_sources_and_keeps_the_index() {
    let home = Home::new();
    let hackage = ".cabal/packages/hackage.haskell.org";
    home.write(&format!("{hackage}/01-index.tar"), b"index");
    home.write(&format!("{hackage}/01-index.cache"), b"cache");
    home.write(
        &format!("{hackage}/aeson/2.2.3.0/aeson-2.2.3.0.tar.gz"),
        b"a",
    );
    home.write(&format!("{hackage}/text/2.1/text-2.1.tar.gz"), b"t");
    let root: PathBuf = home.path.join(hackage);
    let discovery = home.manual("cabal.packages");
    assert_eq!(
        candidates(&home, &discovery),
        [format!("{hackage}/aeson"), format!("{hackage}/text")]
    );
    for kept in ["01-index.tar", "01-index.cache"] {
        assert_eq!(
            skipped(&discovery, &root, kept),
            [SkipReason::UnsupportedLayout],
            "{kept}"
        );
    }
    assert_running_producer_blocks(&home, "cabal.packages", 2);
    assert_in_use_refused(&home, "cabal.packages");
    fs::remove_file(root.join("01-index.tar")).unwrap();
    let discovery = home.manual("cabal.packages");
    assert_eq!(
        *root_result(&discovery, &root),
        RootResult::Refused("clear_root_unmarked")
    );
}

#[test]
fn the_composer_and_cabal_rules_are_proposed_and_manual_only() {
    let registry: ReviewedRules = ReviewedRules::new().unwrap();
    for id in ["composer.files", "cabal.packages"] {
        let rule = registry.clear_rule(id).unwrap().rule();
        assert!(!rule.modes.contains(&RuleMode::AutomaticEviction), "{id}");
        assert!(rule.modes.contains(&RuleMode::ManualEviction), "{id}");
    }
}

#[test]
fn each_installed_version_of_a_version_manager_is_a_unit_of_its_inventory() {
    let home = Home::new();
    for (rule, manager) in [
        ("pyenv.versions", ".pyenv"),
        ("rbenv.versions", ".rbenv"),
        ("nodenv.versions", ".nodenv"),
    ] {
        home.directory(&format!("{manager}/shims"));
        home.write(&format!("{manager}/versions/1.2.3/bin/tool"), b"t");
        home.write(&format!("{manager}/versions/2.0.0/bin/tool"), b"t");
        home.write(&format!("{manager}/version"), b"2.0.0\n");
        let root: PathBuf = home.path.join(format!("{manager}/versions"));
        let discovery = home.manual(rule);
        assert_eq!(
            candidates(&home, &discovery),
            [
                format!("{manager}/versions/1.2.3"),
                format!("{manager}/versions/2.0.0"),
            ],
            "{rule}"
        );
        assert!(
            super::version_entry(rule, &root.join("2.0.0"))
                .unwrap()
                .default
        );
        assert!(
            !super::version_entry(rule, &root.join("1.2.3"))
                .unwrap()
                .default
        );
        fs::remove_dir(home.path.join(format!("{manager}/shims"))).unwrap();
        let discovery = home.manual(rule);
        assert_eq!(
            *root_result(&discovery, &root),
            RootResult::Refused("clear_root_unmarked"),
            "{rule}"
        );
    }
}

#[test]
fn each_rustup_toolchain_is_a_unit_and_the_settings_file_is_the_marker() {
    let home = Home::new();
    home.write(
        ".rustup/toolchains/stable-aarch64-apple-darwin/bin/rustc",
        b"r",
    );
    home.write(
        ".rustup/toolchains/nightly-aarch64-apple-darwin/bin/rustc",
        b"r",
    );
    let root: PathBuf = home.path.join(".rustup/toolchains");
    let discovery = home.manual("rustup.toolchains");
    assert_eq!(
        *root_result(&discovery, &root),
        RootResult::Refused("clear_root_unmarked")
    );
    home.directory(".rustup/settings.toml");
    let discovery = home.manual("rustup.toolchains");
    assert_eq!(
        *root_result(&discovery, &root),
        RootResult::Refused("clear_root_unmarked")
    );
    fs::remove_dir(home.path.join(".rustup/settings.toml")).unwrap();
    home.write(
        ".rustup/settings.toml",
        b"version = \"12\"\ndefault_toolchain = \"stable-aarch64-apple-darwin\"\n",
    );
    let discovery = home.manual("rustup.toolchains");
    assert_eq!(
        candidates(&home, &discovery),
        [
            ".rustup/toolchains/nightly-aarch64-apple-darwin",
            ".rustup/toolchains/stable-aarch64-apple-darwin",
        ]
    );
    let stable = super::version_entry(
        "rustup.toolchains",
        &root.join("stable-aarch64-apple-darwin"),
    )
    .unwrap();
    assert!(stable.default);
    assert_eq!(
        stable.owner_command.as_deref(),
        Some("rustup toolchain uninstall stable-aarch64-apple-darwin")
    );
}

#[test]
fn each_android_virtual_device_with_its_configuration_is_a_unit() {
    let home = Home::new();
    home.write(".android/avd/Pixel_8.avd/config.ini", b"hw.cpu.arch=arm64");
    home.write(".android/avd/Pixel_8.avd/userdata-qemu.img", b"u");
    home.write(".android/avd/Pixel_8.ini", b"path=x");
    home.write(".android/avd/Broken.avd/userdata.img", b"u");
    let root: PathBuf = home.path.join(".android/avd");
    let discovery = home.manual("android.avd");
    assert_eq!(candidates(&home, &discovery), [".android/avd/Pixel_8.avd"]);
    assert_eq!(skipped(&discovery, &root, "Pixel_8.ini").len(), 1);
    assert_eq!(skipped(&discovery, &root, "Broken.avd").len(), 1);
    assert_running_producer_blocks(&home, "android.avd", 1);
}

#[test]
fn the_version_inventory_rules_have_the_inspection_mode_only() {
    let registry: ReviewedRules = ReviewedRules::new().unwrap();
    for id in [
        "pyenv.versions",
        "rbenv.versions",
        "nodenv.versions",
        "rustup.toolchains",
        "android.avd",
        "nvm.versions",
        "java.user-jdks",
        "sdkman.candidates",
        "asdf.installs",
        "mise.installed-versions",
    ] {
        let rule = registry.clear_rule(id).unwrap().rule();
        assert_eq!(rule.modes, [RuleMode::Inspection], "{id}");
        assert!(super::is_inspection_only(spec(id)), "{id}");
        assert!(super::is_inventory_rule(id), "{id}");
    }
}

#[test]
fn each_nvm_version_and_each_user_jdk_with_its_evidence_is_a_unit() {
    let home = Home::new();
    home.write(".nvm/versions/node/v20.11.1/LICENSE", b"l");
    home.write(".nvm/versions/node/v18.19.0/LICENSE", b"l");
    home.directory(".nvm/versions/node/v16.0.0/bin");
    home.write(".nvm/alias/default", b"20\n");
    let root: PathBuf = home.path.join(".nvm/versions/node");
    let discovery = home.manual("nvm.versions");
    assert_eq!(
        candidates(&home, &discovery),
        [".nvm/versions/node/v18.19.0", ".nvm/versions/node/v20.11.1",]
    );
    assert_eq!(skipped(&discovery, &root, "v16.0.0").len(), 1);
    assert!(
        super::version_entry("nvm.versions", &root.join("v20.11.1"))
            .unwrap()
            .default
    );
    let jdks = "Library/Java/JavaVirtualMachines";
    home.write(
        &format!("{jdks}/temurin-21.jdk/Contents/Info.plist"),
        b"<plist/>",
    );
    home.directory(&format!("{jdks}/broken.jdk/Contents"));
    let root: PathBuf = home.path.join(jdks);
    let discovery = home.manual("java.user-jdks");
    assert_eq!(
        candidates(&home, &discovery),
        [format!("{jdks}/temurin-21.jdk")]
    );
    assert_eq!(skipped(&discovery, &root, "broken.jdk").len(), 1);
    assert_running_producer_blocks(&home, "java.user-jdks", 1);
}

#[test]
fn each_version_of_a_group_of_a_version_manager_is_a_unit() {
    let home = Home::new();
    home.directory(".sdkman/bin");
    home.directory(".sdkman/candidates/java/21.0.2-tem/bin");
    home.directory(".sdkman/candidates/java/17.0.10-tem/bin");
    home.directory(".sdkman/candidates/.hidden/1.0");
    home.write(".sdkman/candidates/java/notes.txt", b"n");
    let root: PathBuf = home.path.join(".sdkman/candidates");
    symlink(root.join("java/21.0.2-tem"), root.join("java/current")).unwrap();
    let discovery = home.manual("sdkman.candidates");
    assert_eq!(
        candidates(&home, &discovery),
        [
            ".sdkman/candidates/java/17.0.10-tem",
            ".sdkman/candidates/java/21.0.2-tem",
        ]
    );
    assert_eq!(skipped(&discovery, &root, "java/notes.txt").len(), 1);
    let entry = super::version_entry("sdkman.candidates", &root.join("java/21.0.2-tem")).unwrap();
    assert!(entry.default);
    assert_eq!(
        entry.owner_command.as_deref(),
        Some("sdk uninstall java 21.0.2-tem")
    );
    home.directory(".asdf/plugins/nodejs");
    home.directory(".asdf/installs/nodejs/20.11.1/bin");
    let discovery = home.manual("asdf.installs");
    assert_eq!(
        candidates(&home, &discovery),
        [".asdf/installs/nodejs/20.11.1"]
    );
    home.write(".local/share/mise/installs/.mise-installs.toml", b"");
    home.directory(".local/share/mise/installs/node/22.1.0/bin");
    let discovery = home.manual("mise.installed-versions");
    assert_eq!(
        candidates(&home, &discovery),
        [".local/share/mise/installs/node/22.1.0"]
    );
}

#[test]
fn a_version_manager_root_without_its_marker_has_no_unit() {
    let home = Home::new();
    home.directory(".asdf/installs/nodejs/20.11.1/bin");
    let discovery = home.manual("asdf.installs");
    assert_eq!(candidates(&home, &discovery), Vec::<String>::new());
}

#[test]
fn each_download_of_lima_and_of_colima_is_a_unit() {
    let home = Home::new();
    let hash: String = "ab".repeat(32);
    let lima = "Library/Caches/lima/download/by-url-sha256";
    home.write(
        &format!("{lima}/{hash}/url"),
        b"https://example.invalid/image.qcow2",
    );
    home.write(&format!("{lima}/{hash}/data"), b"image");
    home.write(&format!("{lima}/mine/data"), b"keep");
    let colima = "Library/Caches/colima/caches";
    home.write(&format!("{colima}/{hash}"), b"image");
    home.write(&format!("{colima}/{hash}.downloading"), b"part");
    for (rule, root, unit, refused) in [
        (
            "lima.download-cache",
            lima,
            format!("{lima}/{hash}"),
            "mine".to_owned(),
        ),
        (
            "colima.download-cache",
            colima,
            format!("{colima}/{hash}"),
            format!("{hash}.downloading"),
        ),
    ] {
        let discovery = home.manual(rule);
        assert_eq!(candidates(&home, &discovery), [unit], "{rule}");
        assert_eq!(
            skipped(&discovery, &home.path.join(root), &refused),
            [SkipReason::ProtectedData],
            "{rule}"
        );
        assert_running_producer_blocks(&home, rule, 1);
        assert_in_use_refused(&home, rule);
    }
}

#[test]
fn each_first_level_directory_of_the_sccache_cache_is_a_unit() {
    let home = Home::new();
    let root = "Library/Caches/Mozilla.sccache";
    home.write(&format!("{root}/0/f/0f12"), b"o");
    home.write(&format!("{root}/preprocessor/0/1/01ab"), b"p");
    let discovery = home.manual("sccache.cache");
    assert_eq!(candidates(&home, &discovery), [format!("{root}/0")]);
    assert_eq!(
        skipped(&discovery, &home.path.join(root), "preprocessor"),
        [SkipReason::ProtectedData]
    );
    assert_running_producer_blocks(&home, "sccache.cache", 1);
    assert_in_use_refused(&home, "sccache.cache");
}

#[test]
fn each_package_directory_of_the_julia_compile_cache_is_a_unit() {
    let home = Home::new();
    let root = ".julia/compiled";
    home.write(&format!("{root}/v1.11/Example/abcde_12345.ji"), b"j");
    home.write(&format!("{root}/v1.11/Example/abcde_12345.dylib"), b"d");
    home.write(&format!("{root}/v1.10/JSON/fghij_67890.ji"), b"j");
    home.write(&format!("{root}/v1.11/notes.txt"), b"n");
    let unmarked = home.manual("julia.compiled");
    assert_eq!(candidates(&home, &unmarked), Vec::<String>::new());
    home.directory(".julia/environments/v1.11");
    let discovery = home.manual("julia.compiled");
    assert_eq!(
        candidates(&home, &discovery),
        [
            format!("{root}/v1.10/JSON"),
            format!("{root}/v1.11/Example"),
        ]
    );
    assert_eq!(
        skipped(&discovery, &home.path.join(root), "v1.11/notes.txt").len(),
        1
    );
    assert_running_producer_blocks(&home, "julia.compiled", 2);
    assert_in_use_refused(&home, "julia.compiled");
}
