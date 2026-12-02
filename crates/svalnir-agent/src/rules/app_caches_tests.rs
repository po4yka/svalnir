//! Fixture tests of `application.cache-inventory`. Each cache is in a
//! temporary home directory.

use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;

use svalnir_core::process::Uid;
use svalnir_core::rule::{LifecycleState, RuleMode};

use super::{
    APP_CACHE_RULE_ID, AppCacheHost, AppCacheInspection, AppCacheRootOutcome, AppCacheUnitOutcome,
    InstalledIdentifiers, MAX_UNITS_PER_ROOT, OwnerEvidence, has_identifier_form,
};
use crate::apps::{MeasureLimits, SizeReading};
use crate::protection::ProtectedLocations;
use crate::rules::ReviewedRules;
use crate::scan::{CancellationToken, FullDiskAccess, WallScanClock};
use svalnir_core::rule::RuleRegistry as _;

struct Home {
    _directory: tempfile::TempDir,
    path: PathBuf,
    locations: ProtectedLocations,
    principal: Uid,
}

impl Home {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let root: PathBuf = std::fs::canonicalize(directory.path()).unwrap();
        let home: PathBuf = root.join("home");
        let state: PathBuf = home.join("Library/Application Support/Svalnir");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::create_dir_all(home.join("Library/Caches")).unwrap();
        let principal: Uid = Uid::new(std::fs::metadata(&home).unwrap().uid());
        Self {
            locations: ProtectedLocations::resolve(Some(&home), Some(&state)),
            _directory: directory,
            path: home,
            principal,
        }
    }

    fn cache(&self, name: &str) -> PathBuf {
        let path: PathBuf = self.path.join("Library/Caches").join(name);
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(path.join("blob"), vec![3_u8; 4_000]).unwrap();
        path
    }

    fn container_cache(&self, container: &str) -> PathBuf {
        let path: PathBuf = self
            .path
            .join("Library/Containers")
            .join(container)
            .join("Data/Library/Caches");
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(path.join("blob"), vec![3_u8; 4_000]).unwrap();
        path
    }

    fn inspect(
        &self,
        access: FullDiskAccess,
        exclusions: &[PathBuf],
        installed: &InstalledIdentifiers,
    ) -> AppCacheInspection {
        let registry: ReviewedRules = ReviewedRules::new().unwrap();
        registry.app_caches().inspect(
            AppCacheHost {
                principal: self.principal,
                locations: &self.locations,
                user_exclusions: exclusions,
                full_disk_access: access,
            },
            installed,
            MeasureLimits::default(),
            &CancellationToken::new(),
            &WallScanClock,
        )
    }
}

fn installed(home: &Home) -> InstalledIdentifiers {
    let mut installed = InstalledIdentifiers::default();
    installed.insert(
        "com.example.App",
        home.path.join("Applications/Example.app"),
    );
    installed
}

fn owner_of<'a>(inspection: &'a AppCacheInspection, root: usize, name: &str) -> &'a OwnerEvidence {
    &inspection.roots[root]
        .units
        .iter()
        .find(|unit| unit.name == name)
        .unwrap_or_else(|| panic!("no unit {name}"))
        .owner
}

#[test]
fn fixture_caches_give_each_owner_evidence() {
    let home = Home::new();
    home.cache("com.example.App");
    home.cache("org.other.Tool");
    home.cache("Homebrew");
    std::os::unix::fs::symlink(
        home.path.join("elsewhere"),
        home.path.join("Library/Caches/link"),
    )
    .unwrap();
    home.container_cache("COM.EXAMPLE.APP");
    let inspection = home.inspect(FullDiskAccess::Granted, &[], &installed(&home));
    assert_eq!(inspection.roots[0].outcome, AppCacheRootOutcome::Examined);
    assert_eq!(inspection.roots[1].outcome, AppCacheRootOutcome::Examined);
    assert!(matches!(
        owner_of(&inspection, 0, "com.example.App"),
        OwnerEvidence::InstalledApplication { .. }
    ));
    assert_eq!(
        owner_of(&inspection, 0, "org.other.Tool"),
        &OwnerEvidence::IdentifierInName {
            identifier: "org.other.Tool".to_owned()
        }
    );
    assert_eq!(
        owner_of(&inspection, 0, "Homebrew"),
        &OwnerEvidence::NoOwnerFound
    );
    let link = inspection.roots[0]
        .units
        .iter()
        .find(|unit| unit.name == "link")
        .unwrap();
    assert_eq!(link.outcome, AppCacheUnitOutcome::SymbolicLink);
    // The container name is the identifier, with the case ignored.
    assert!(matches!(
        owner_of(&inspection, 1, "COM.EXAMPLE.APP"),
        OwnerEvidence::InstalledApplication { .. }
    ));
    let measured = inspection.roots[0]
        .units
        .iter()
        .find(|unit| unit.name == "Homebrew")
        .unwrap();
    assert!(matches!(
        measured.outcome,
        AppCacheUnitOutcome::Measured {
            size: SizeReading::Measured { .. }
        }
    ));
}

/// ACC-02: a root that macOS guards gives no unit and the stable reason
/// without Full Disk Access, and its units with it.
#[test]
fn a_guarded_root_gives_no_unit_without_full_disk_access() {
    let home = Home::new();
    home.cache("Homebrew");
    home.container_cache("com.example.App");
    for access in [FullDiskAccess::NotGranted, FullDiskAccess::Unknown] {
        let inspection = home.inspect(access, &[], &installed(&home));
        let container = &inspection.roots[1];
        assert!(container.needs_full_disk_access);
        assert_eq!(
            container.outcome,
            AppCacheRootOutcome::Refused("access_not_granted")
        );
        assert_eq!(container.units.len(), 0);
        // The root that macOS does not guard is examined.
        assert!(!inspection.roots[0].needs_full_disk_access);
        assert_eq!(inspection.roots[0].units.len(), 1);
    }
    let inspection = home.inspect(FullDiskAccess::Granted, &[], &installed(&home));
    assert_eq!(inspection.roots[1].units.len(), 1);
}

#[test]
fn the_unit_count_of_a_root_is_bounded() {
    let home = Home::new();
    let caches: PathBuf = home.path.join("Library/Caches");
    for index in 0..MAX_UNITS_PER_ROOT + 3 {
        std::fs::write(caches.join(format!("file-{index:05}")), b"x").unwrap();
    }
    let inspection = home.inspect(FullDiskAccess::NotGranted, &[], &installed(&home));
    assert_eq!(inspection.roots[0].units.len(), MAX_UNITS_PER_ROOT);
    assert_eq!(inspection.roots[0].units_omitted, 3);
}

#[test]
fn an_excluded_unit_is_not_measured_and_a_linked_root_is_refused() {
    let home = Home::new();
    let excluded: PathBuf = home.cache("com.example.App");
    let inspection = home.inspect(FullDiskAccess::Granted, &[excluded], &installed(&home));
    assert_eq!(
        inspection.roots[0].units[0].outcome,
        AppCacheUnitOutcome::ExcludedPath
    );
    let home = Home::new();
    let caches: PathBuf = home.path.join("Library/Caches");
    std::fs::remove_dir(&caches).unwrap();
    std::os::unix::fs::symlink(home.path.join("Library"), &caches).unwrap();
    let inspection = home.inspect(FullDiskAccess::Granted, &[], &installed(&home));
    assert_eq!(
        inspection.roots[0].outcome,
        AppCacheRootOutcome::Refused("root_not_directory")
    );
    assert_eq!(inspection.roots[1].outcome, AppCacheRootOutcome::Absent);
}

#[test]
fn identifier_form() {
    for valid in ["com.example.App", "org.swift.swiftpm", "a.b"] {
        assert!(has_identifier_form(valid), "{valid}");
    }
    for invalid in [
        "Homebrew", "1.2.3", "com..x", "com.", ".com.x", "a/b.c", "pip",
    ] {
        assert!(!has_identifier_form(invalid), "{invalid}");
    }
}

#[test]
fn the_rule_is_registered_with_the_inspection_mode_only() {
    let registry: ReviewedRules = ReviewedRules::new().unwrap();
    let rule = registry
        .rules()
        .into_iter()
        .find(|rule| rule.reference.id.as_str() == APP_CACHE_RULE_ID)
        .unwrap();
    assert_eq!(rule.modes, vec![RuleMode::Inspection]);
    assert!(
        rule.layouts
            .iter()
            .all(|layout| layout.lifecycle == LifecycleState::Proposed)
    );
    assert!(!rule.roots[0].needs_full_disk_access());
    assert!(rule.roots[1].needs_full_disk_access());
    // The root of Docker Desktop of `container.build-cache` is guarded too.
    assert!(registry.owner_tools().container().roots[0].needs_full_disk_access());
}
