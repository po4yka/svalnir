//! Tests of the rules of the Xcode and Apple tool caches
//! (`docs/CLEANUP_RULES.md` section 12, "Xcode and Apple tool caches").
//!
//! Each test makes a home directory with fixture caches in a temporary
//! directory. No test reads a real cache or the process table: the process
//! evidence comes from a fixture.

use std::path::PathBuf;

use svalnir_core::rule::{LifecycleState, RuleMode};

use super::tests::{
    Home, candidates, discover, manual, manual_registry, month_later, skip_reasons,
};
use super::{
    SIMULATOR_CACHES_RULE_ID, VersionMark, XCODE_ARCHIVES_RULE_ID, XCODE_CACHE_RULE_ID,
    XCODE_COMPILATION_CACHE_RULE_ID, XCODE_DEVICE_SUPPORT_RULE_ID,
    XCODE_DOCUMENTATION_CACHE_RULE_ID, XCODE_MODULE_CACHE_RULE_ID, XCODE_PREVIEW_SUPPORT_RULE_ID,
    device_support_marks, spec_of,
};
use crate::rules::eviction::{EvictionDiscovery, RootResult};
use crate::rules::fixture::FixtureEnvironment;
use crate::rules::model::SkipReason;
use crate::rules::registry::ReviewedRules;
use crate::rules::xcode::{ProducerProcesses, XCODE_PRODUCER_EXECUTABLES};

/// One rule with removal modes: the files of a marked fixture root, the
/// units that the discovery must give, the root, and the one file whose
/// removal takes the marker away.
struct Case {
    rule: &'static str,
    files: &'static [&'static str],
    units: &'static [&'static str],
    root: &'static str,
    marker: &'static str,
}

const DEVELOPER: &str = "Library/Developer/Xcode";

const CASES: [Case; 7] = [
    Case {
        rule: XCODE_DEVICE_SUPPORT_RULE_ID,
        files: &[
            "Library/Developer/Xcode/iOS DeviceSupport/17.0 (21A329)/Symbols/usr/lib/dyld",
            "Library/Developer/Xcode/iOS DeviceSupport/16.4 (20E247)/Info.plist",
            "Library/Developer/Xcode/iOS DeviceSupport/.DS_Store",
        ],
        units: &[
            "Library/Developer/Xcode/iOS DeviceSupport/16.4 (20E247)",
            "Library/Developer/Xcode/iOS DeviceSupport/17.0 (21A329)",
        ],
        root: "Library/Developer/Xcode/iOS DeviceSupport",
        marker: "Library/Developer/Xcode/iOS DeviceSupport/17.0 (21A329)/Symbols",
    },
    Case {
        rule: XCODE_CACHE_RULE_ID,
        files: &[
            "Library/Caches/com.apple.dt.Xcode/Cache.db",
            "Library/Caches/com.apple.dt.Xcode/Cache.db-wal",
            "Library/Caches/com.apple.dt.Xcode/fsCachedData/0A1B",
        ],
        units: &["Library/Caches/com.apple.dt.Xcode/fsCachedData"],
        root: "Library/Caches/com.apple.dt.Xcode",
        marker: "",
    },
    Case {
        rule: XCODE_MODULE_CACHE_RULE_ID,
        files: &[
            "Library/Developer/Xcode/DerivedData/ModuleCache.noindex/Session.modulevalidation",
            "Library/Developer/Xcode/DerivedData/ModuleCache.noindex/3KXQ2/Foundation-1.pcm",
        ],
        units: &["Library/Developer/Xcode/DerivedData/ModuleCache.noindex/3KXQ2"],
        root: "Library/Developer/Xcode/DerivedData/ModuleCache.noindex",
        marker: "Library/Developer/Xcode/DerivedData/ModuleCache.noindex/Session.modulevalidation",
    },
    Case {
        rule: XCODE_COMPILATION_CACHE_RULE_ID,
        files: &[
            "Library/Developer/Xcode/DerivedData/ModuleCache.noindex/x",
            "Library/Developer/Xcode/DerivedData/CompilationCache.noindex/generic/v1/data",
        ],
        units: &["Library/Developer/Xcode/DerivedData/CompilationCache.noindex/generic"],
        root: "Library/Developer/Xcode/DerivedData/CompilationCache.noindex",
        marker: "Library/Developer/Xcode/DerivedData/ModuleCache.noindex",
    },
    Case {
        rule: XCODE_PREVIEW_SUPPORT_RULE_ID,
        files: &[
            "Library/Developer/Xcode/UserData/Previews/Simulator Devices/device_set.plist",
            "Library/Developer/Xcode/UserData/Previews/Simulator Devices/6D2C1E9A-0B3F-4D4E-9A51-2C7B8E3F1A20/device.plist",
        ],
        units: &[
            "Library/Developer/Xcode/UserData/Previews/Simulator Devices/6D2C1E9A-0B3F-4D4E-9A51-2C7B8E3F1A20",
        ],
        root: "Library/Developer/Xcode/UserData/Previews/Simulator Devices",
        marker: "Library/Developer/Xcode/UserData/Previews/Simulator Devices/6D2C1E9A-0B3F-4D4E-9A51-2C7B8E3F1A20/device.plist",
    },
    Case {
        rule: XCODE_DOCUMENTATION_CACHE_RULE_ID,
        files: &[
            "Library/Developer/Xcode/UserData/IDEFindNavigatorScopes.plist",
            "Library/Developer/Xcode/DocumentationCache/v265/index",
        ],
        units: &["Library/Developer/Xcode/DocumentationCache/v265"],
        root: "Library/Developer/Xcode/DocumentationCache",
        marker: "Library/Developer/Xcode/UserData",
    },
    Case {
        rule: SIMULATOR_CACHES_RULE_ID,
        files: &[
            "Library/Developer/CoreSimulator/Devices/device_set.plist",
            "Library/Developer/CoreSimulator/Caches/dyld/23A339/dyld_sim_shared_cache_arm64e",
        ],
        units: &["Library/Developer/CoreSimulator/Caches/dyld"],
        root: "Library/Developer/CoreSimulator/Caches",
        marker: "Library/Developer/CoreSimulator/Devices",
    },
];

fn fixture(case: &Case) -> Home {
    let home = Home::new();
    for file in case.files {
        home.write(file, b"x");
    }
    home
}

fn root_result(discovery: &EvictionDiscovery, root: &std::path::Path) -> RootResult {
    discovery
        .roots
        .iter()
        .find(|report| report.path.as_deref() == Some(root))
        .unwrap_or_else(|| panic!("no report of {}: {discovery:?}", root.display()))
        .result
        .clone()
}

#[test]
fn each_rule_of_the_family_gives_its_units_from_a_marked_root() {
    for case in &CASES {
        let home: Home = fixture(case);
        let discovery: EvictionDiscovery = manual(&home, case.rule);
        assert_eq!(candidates(&home, &discovery), case.units, "{}", case.rule);
        assert!(
            matches!(
                root_result(&discovery, &home.path.join(case.root)),
                RootResult::Examined { .. }
            ),
            "{}",
            case.rule
        );
    }
}

#[test]
fn a_root_with_no_marker_gives_no_unit() {
    for case in &CASES {
        let home: Home = fixture(case);
        if case.marker.is_empty() {
            // `xcode.cache`: the marker is `Cache.db` or `fsCachedData`.
            std::fs::remove_dir_all(home.path.join(case.root)).unwrap();
            home.write(&format!("{}/other/file", case.root), b"x");
        } else {
            let marker: PathBuf = home.path.join(case.marker);
            if marker.is_dir() {
                std::fs::remove_dir_all(&marker).unwrap();
            } else {
                std::fs::remove_file(&marker).unwrap();
            }
        }
        let discovery: EvictionDiscovery = manual(&home, case.rule);
        assert!(candidates(&home, &discovery).is_empty(), "{}", case.rule);
        assert_eq!(
            root_result(&discovery, &home.path.join(case.root)),
            RootResult::Refused("clear_root_unmarked"),
            "{}",
            case.rule
        );
        assert!(!discovery.complete, "{}", case.rule);
    }
}

#[test]
fn a_running_xcode_blocks_each_unit_of_each_rule() {
    for case in &CASES {
        let home: Home = fixture(case);
        let environment: FixtureEnvironment = month_later();
        environment.set_producer(ProducerProcesses::Running);
        let discovery: EvictionDiscovery = discover(
            &manual_registry(),
            &home,
            case.rule,
            &RuleMode::ManualEviction,
            &environment,
        );
        assert_eq!(
            discovery.candidates.len(),
            case.units.len(),
            "{}",
            case.rule
        );
        for candidate in &discovery.candidates {
            assert_eq!(
                candidate.discovered.blockers,
                [SkipReason::ActiveProducer],
                "{}",
                case.rule
            );
        }
        // Evidence that is not known blocks each unit too.
        environment.set_producer(ProducerProcesses::Unknown);
        let discovery: EvictionDiscovery = discover(
            &manual_registry(),
            &home,
            case.rule,
            &RuleMode::ManualEviction,
            &environment,
        );
        assert!(candidates(&home, &discovery).is_empty(), "{}", case.rule);
    }
}

#[test]
fn the_process_evidence_of_each_rule_has_the_executables_of_xcode() {
    for id in CASES
        .iter()
        .map(|case| case.rule)
        .chain([XCODE_ARCHIVES_RULE_ID])
    {
        let spec = spec_of(id).unwrap();
        for name in XCODE_PRODUCER_EXECUTABLES {
            assert!(spec.processes.contains(&name), "{id} has no {name}");
        }
    }
}

#[test]
fn a_child_that_is_not_a_directory_is_not_a_unit_of_a_directory_rule() {
    let home: Home = fixture(&CASES[0]);
    let discovery: EvictionDiscovery = manual(&home, XCODE_DEVICE_SUPPORT_RULE_ID);
    let root: PathBuf = home.path.join(DEVELOPER).join("iOS DeviceSupport");
    assert_eq!(
        skip_reasons(&discovery, &root, ".DS_Store"),
        [SkipReason::UnsupportedLayout]
    );
    // The URL cache database of Xcode stays.
    let home: Home = fixture(&CASES[1]);
    let discovery: EvictionDiscovery = manual(&home, XCODE_CACHE_RULE_ID);
    let root: PathBuf = home.path.join("Library/Caches/com.apple.dt.Xcode");
    assert_eq!(
        skip_reasons(&discovery, &root, "Cache.db"),
        [SkipReason::ProtectedData]
    );
    assert_eq!(
        skip_reasons(&discovery, &root, "Cache.db-wal"),
        [SkipReason::ProtectedData]
    );
    // The device set of the preview devices stays.
    let home: Home = fixture(&CASES[4]);
    let discovery: EvictionDiscovery = manual(&home, XCODE_PREVIEW_SUPPORT_RULE_ID);
    let root: PathBuf = home
        .path
        .join("Library/Developer/Xcode/UserData/Previews/Simulator Devices");
    assert_eq!(
        skip_reasons(&discovery, &root, "device_set.plist"),
        [SkipReason::ProtectedData]
    );
}

#[test]
fn the_archives_are_an_inspection_with_no_removal_mode() {
    let home = Home::new();
    home.write("Library/Developer/Xcode/UserData/x", b"x");
    home.write(
        "Library/Developer/Xcode/Archives/2026-11-02/App 02.11.26, 10.15.xcarchive/Info.plist",
        b"x",
    );
    // A released build: no removal mode, and the layout is `proposed`.
    let registry: ReviewedRules = ReviewedRules::new().unwrap();
    let rule = registry.clear_rule(XCODE_ARCHIVES_RULE_ID).unwrap().rule();
    assert_eq!(rule.modes, [RuleMode::Inspection]);
    // A fixture lifecycle state keeps the layout `proposed`, so no
    // discovery for an eviction examines the rule.
    let registry: ReviewedRules = manual_registry();
    let rule = registry.clear_rule(XCODE_ARCHIVES_RULE_ID).unwrap().rule();
    assert!(
        rule.layouts
            .iter()
            .all(|layout| layout.lifecycle == LifecycleState::Proposed)
    );
    let discovery: EvictionDiscovery = manual(&home, XCODE_ARCHIVES_RULE_ID);
    assert_eq!(discovery.candidates.len(), 0);
    assert!(discovery.roots.is_empty(), "{:?}", discovery.roots);
    assert!(super::is_inspection_only(
        spec_of(XCODE_ARCHIVES_RULE_ID).unwrap()
    ));
    // The inspection lists each date directory.
    let request_host = home.host();
    let cancel = crate::scan::CancellationToken::new();
    let (inspection, _) = registry
        .inspect_clear(
            XCODE_ARCHIVES_RULE_ID,
            &crate::rules::eviction::EvictionRequest {
                host: &request_host,
                purpose: &RuleMode::Inspection,
                rules: None,
                volumes: None,
                known: None,
                limits: crate::rules::model::DiscoveryLimits::default(),
                cancel: &cancel,
                projects: None,
            },
            &month_later(),
        )
        .unwrap();
    assert_eq!(
        candidates(&home, &inspection),
        ["Library/Developer/Xcode/Archives/2026-11-02"]
    );
}

#[test]
fn the_device_support_marks_name_the_newest_version_of_a_folder() {
    assert_eq!(
        device_support_marks(&[
            "16.4 (20E247)",
            "iPhone15,2 17.0.3 (21A360)",
            "17.0.3 (21A360) arm64e",
            "17.0 (21A329)",
            "Unknown",
        ]),
        [
            VersionMark::OlderThanNewest,
            VersionMark::Newest,
            VersionMark::Newest,
            VersionMark::OlderThanNewest,
            VersionMark::VersionUnknown,
        ]
    );
    assert_eq!(
        device_support_marks(&["Unknown"]),
        [VersionMark::VersionUnknown]
    );
    assert_eq!(device_support_marks(&[]), []);
}
