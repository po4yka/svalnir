//! Tests of the rules of the declaration form "versioned installation"
//! (`docs/CLEANUP_RULES.md` section 12, "Superseded versions").
//!
//! Each test makes a home directory with fixture versions in a temporary
//! directory. No test reads a real installation.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use super::tests::{Home, candidates, manual, skip_reasons};
use super::{
    ActiveState, CLAUDE_CODE_VERSIONS, CLAUDE_CODE_VERSIONS_RULE_ID, GRADLE_WRAPPER_DISTS_RULE_ID,
    JETBRAINS_CACHES_RULE_ID, active_state, recheck_unit, versioned_of,
};
use crate::rules::eviction::EvictionDiscovery;
use crate::rules::model::SkipReason;
use crate::rules::projects::UnitRecheck;

const CLAUDE: &str = ".local/share/claude/versions";

/// Three versions of Claude Code, with the active link at `active`.
fn claude(home: &Home, active: &str) -> PathBuf {
    for version in ["2.0.9", "2.0.10", "2.1.0-beta.1", "notes"] {
        home.write(&format!("{CLAUDE}/{version}"), b"binary");
    }
    let root: PathBuf = home.path.join(CLAUDE);
    point(home, &root.join(active));
    root
}

fn point(home: &Home, target: &Path) {
    let link: PathBuf = home.path.join(".local/bin/claude");
    fs::create_dir_all(link.parent().unwrap()).unwrap();
    drop(fs::remove_file(&link));
    symlink(target, &link).unwrap();
}

#[test]
fn only_a_version_that_is_not_active_and_not_kept_is_a_unit() {
    let home = Home::new();
    let root: PathBuf = claude(&home, "2.0.9");
    let discovery: EvictionDiscovery = manual(&home, CLAUDE_CODE_VERSIONS_RULE_ID);
    // `2.0.10` is the newest release; the pre-release `2.1.0-beta.1` is
    // newer than it, so it is the one kept, and `2.0.9` is active.
    assert_eq!(candidates(&home, &discovery), [format!("{CLAUDE}/2.0.10")]);
    assert_eq!(
        skip_reasons(&discovery, &root, "2.0.9"),
        [SkipReason::ActiveVersion]
    );
    assert_eq!(
        skip_reasons(&discovery, &root, "2.1.0-beta.1"),
        [SkipReason::KeptVersion]
    );
    // A name with no version is not a unit.
    assert_eq!(
        skip_reasons(&discovery, &root, "notes"),
        [SkipReason::VersionUnknown]
    );
}

#[test]
fn an_active_link_that_moves_to_the_unit_before_the_step_refuses_it() {
    let home = Home::new();
    let root: PathBuf = claude(&home, "2.0.9");
    let unit: PathBuf = root.join("2.0.10");
    assert_eq!(
        recheck_unit(&CLAUDE_CODE_VERSIONS, home.principal, &root, &unit, &[]),
        UnitRecheck::Passed
    );
    // The updater moved the active link to the unit after the plan.
    point(&home, &unit);
    assert_eq!(
        recheck_unit(&CLAUDE_CODE_VERSIONS, home.principal, &root, &unit, &[]),
        UnitRecheck::Refused("unit_active_version")
    );
    // A link that cannot be resolved keeps each version.
    point(&home, &root.join("absent"));
    assert_eq!(
        recheck_unit(&CLAUDE_CODE_VERSIONS, home.principal, &root, &unit, &[]),
        UnitRecheck::Refused("unit_active_version")
    );
    // With no link, the unit is superseded again.
    fs::remove_file(home.path.join(".local/bin/claude")).unwrap();
    assert_eq!(
        recheck_unit(&CLAUDE_CODE_VERSIONS, home.principal, &root, &unit, &[]),
        UnitRecheck::Passed
    );
    // The removal of the newest version makes the unit a kept one.
    fs::remove_file(root.join("2.1.0-beta.1")).unwrap();
    assert_eq!(
        recheck_unit(&CLAUDE_CODE_VERSIONS, home.principal, &root, &unit, &[]),
        UnitRecheck::Refused("unit_kept_version")
    );
}

#[test]
fn the_active_state_comes_from_the_link_only() {
    let home = Home::new();
    let root: PathBuf = claude(&home, "2.0.10");
    let versioned = versioned_of(CLAUDE_CODE_VERSIONS_RULE_ID).unwrap();
    assert_eq!(
        active_state(versioned, &root),
        ActiveState::Named("2.0.10".to_owned())
    );
    // A link to a file outside the root names no version of the root.
    home.write("elsewhere/claude", b"binary");
    point(&home, &home.path.join("elsewhere/claude"));
    assert_eq!(active_state(versioned, &root), ActiveState::None);
    // A regular file at the place of the link is not known.
    fs::remove_file(home.path.join(".local/bin/claude")).unwrap();
    home.write(".local/bin/claude", b"binary");
    assert_eq!(active_state(versioned, &root), ActiveState::Unknown);
    // A rule with no link has no active version.
    let gradle = versioned_of(GRADLE_WRAPPER_DISTS_RULE_ID).unwrap();
    assert_eq!(active_state(gradle, &root), ActiveState::None);
}

#[test]
fn the_wrapper_distributions_keep_the_two_newest_of_each_type() {
    let home = Home::new();
    for name in [
        "gradle-8.5-bin",
        "gradle-8.10-bin",
        "gradle-8.11-rc-1-bin",
        "gradle-8.4-bin",
        "gradle-8.5-all",
    ] {
        home.write(&format!(".gradle/wrapper/dists/{name}/abc123/x"), b"x");
    }
    let discovery: EvictionDiscovery = manual(&home, GRADLE_WRAPPER_DISTS_RULE_ID);
    assert_eq!(
        candidates(&home, &discovery),
        [
            ".gradle/wrapper/dists/gradle-8.4-bin",
            ".gradle/wrapper/dists/gradle-8.5-bin"
        ]
    );
}

#[test]
fn the_ide_caches_keep_the_newest_version_of_each_product() {
    let home = Home::new();
    for name in [
        "IntelliJIdea2024.1",
        "IntelliJIdea2024.2",
        "PyCharm2023.3",
        "Toolbox",
    ] {
        home.write(&format!("Library/Caches/JetBrains/{name}/caches/x"), b"x");
    }
    let discovery: EvictionDiscovery = manual(&home, JETBRAINS_CACHES_RULE_ID);
    assert_eq!(
        candidates(&home, &discovery),
        ["Library/Caches/JetBrains/IntelliJIdea2024.1"]
    );
    let root: PathBuf = home.path.join("Library/Caches/JetBrains");
    assert_eq!(
        skip_reasons(&discovery, &root, "Toolbox"),
        [SkipReason::VersionUnknown]
    );
}

#[test]
fn a_child_with_no_marker_entry_does_not_count_as_a_newer_version() {
    let home = Home::new();
    home.write(
        "Library/Android/sdk/ndk/26.1.10909125/source.properties",
        b"x",
    );
    home.write(
        "Library/Android/sdk/ndk/25.2.9519653/source.properties",
        b"x",
    );
    // The empty directory of a failed download of a newer version.
    fs::create_dir_all(home.path.join("Library/Android/sdk/ndk/27.0.11718014")).unwrap();
    let discovery: EvictionDiscovery = manual(&home, super::ANDROID_NDK_RULE_ID);
    assert_eq!(
        candidates(&home, &discovery),
        ["Library/Android/sdk/ndk/25.2.9519653"]
    );
    let root: PathBuf = home.path.join("Library/Android/sdk/ndk");
    assert_eq!(
        skip_reasons(&discovery, &root, "26.1.10909125"),
        [SkipReason::KeptVersion]
    );
    assert_eq!(
        skip_reasons(&discovery, &root, "27.0.11718014"),
        [SkipReason::VersionUnknown]
    );
}
