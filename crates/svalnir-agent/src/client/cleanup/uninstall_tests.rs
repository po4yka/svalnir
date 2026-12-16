//! Fixture tests of the uninstall plan of one application. Each bundle and
//! each Library entry is in a temporary directory; the signatures and the
//! process evidence are injected. Nothing is moved to the Trash.

use std::path::PathBuf;

use svalnir_core::action::{ClientRole, Principal, TargetBinding};
use svalnir_core::app::EvidenceClass;
use svalnir_core::id::{BootId, ClockDomainId, PolicyRevisionId};
use svalnir_core::policy::{ContinuityGeneration, EvaluationClock};
use svalnir_core::process::Uid;
use svalnir_core::time::{MonotonicNanos, WallTime};

use super::{UninstallError, UninstallPlan, UninstallSelection, UninstallSources, plan_uninstall};
use crate::apps::tests::{FakeSignatures, Fixture, make_bundle, make_data};
use crate::apps::{InventoryRequest, SignatureReading};
use crate::client::cleanup::ManualPlanInputs;
use crate::protection::ProtectedLocations;
use crate::rules::DiscoveryHost;
use crate::rules::fixture::{FixtureEnvironment, FixtureUse};
use crate::scan::{CancellationToken, FullDiskAccess, WallScanClock};

struct World {
    fixture: Fixture,
    signatures: FakeSignatures,
    bundle: PathBuf,
    environment: FixtureEnvironment,
    access: FullDiskAccess,
}

impl World {
    /// An application with each evidence class, and one data entry of each
    /// kind of object.
    fn new() -> Self {
        let fixture = Fixture::new();
        std::fs::create_dir_all(fixture.library("Application Support/Svalnir")).unwrap();
        let bundle: PathBuf = fixture.applications.join("Example.app");
        make_bundle(&bundle, Some("com.example.App"), "Example");
        make_data(&fixture.library("Containers/com.example.App/Data"));
        make_data(&fixture.library("Caches/com.example.App"));
        make_data(&fixture.library("Application Support/Example"));
        make_data(&fixture.library("Group Containers/group.com.example"));
        std::fs::create_dir_all(fixture.library("Preferences")).unwrap();
        std::fs::write(fixture.library("Preferences/com.example.App.plist"), b"x").unwrap();
        let mut signatures = FakeSignatures::default();
        signatures.0.insert(
            bundle.clone(),
            SignatureReading::Read {
                team_identifier: Some("ABCDE12345".to_owned()),
                platform: false,
                app_groups: vec!["group.com.example".to_owned()],
            },
        );
        let environment = FixtureEnvironment::days_later(0);
        environment.set_use(FixtureUse::NotInUse);
        Self {
            fixture,
            signatures,
            bundle,
            environment,
            access: FullDiskAccess::Granted,
        }
    }

    fn plan(
        &self,
        name: &str,
        selection: &UninstallSelection,
    ) -> Result<UninstallPlan, UninstallError> {
        let config = svalnir_core::config::parse_and_validate("schema_version = 1\n")
            .config()
            .unwrap()
            .clone();
        let principal_uid: Uid = Uid::new(std::os::unix::fs::MetadataExt::uid(
            &std::fs::metadata(&self.fixture.home).unwrap(),
        ));
        let state: PathBuf = self
            .fixture
            .home
            .join("Library/Application Support/Svalnir");
        let locations = ProtectedLocations::resolve(Some(&self.fixture.home), Some(&state));
        let host = DiscoveryHost::manual(principal_uid, locations, &config);
        let request: InventoryRequest = self.fixture.request(self.access);
        let principal = Principal {
            uid: principal_uid,
            session: None,
            role: ClientRole::Cli,
            client_name: None,
        };
        let clock = EvaluationClock {
            now: MonotonicNanos::new(1_000_000_000_000),
            clock_domain: ClockDomainId::new("clock_main").unwrap(),
            boot_id: BootId::new("boot_1").unwrap(),
            continuity: ContinuityGeneration::new(0),
            last_discontinuity: None,
        };
        let revision = PolicyRevisionId::new("policy_1").unwrap();
        let cancel = CancellationToken::new();
        plan_uninstall(
            name,
            selection,
            &UninstallSources {
                inventory: &request,
                signatures: &self.signatures,
                host: &host,
                environment: &self.environment,
                cancel: &cancel,
                clock: &WallScanClock,
            },
            &ManualPlanInputs {
                plan_text: "plan_uninstall",
                principal: &principal,
                policy_revision: &revision,
                config: &config,
                clock: &clock,
                created_wall: WallTime::from_unix(1_800_000_000, 0).unwrap(),
                home_directory: None,
            },
        )
    }
}

fn code(result: Result<UninstallPlan, UninstallError>) -> (&'static str, Option<&'static str>) {
    match result {
        Err(UninstallError::Refused { code, reason, .. }) => (code, reason),
        other => panic!("not a refusal: {other:?}"),
    }
}

/// The paths of the targets of a plan, in its sequence.
fn target_paths(plan: &UninstallPlan) -> Vec<PathBuf> {
    let sealed = plan.outcome.plan.as_ref().unwrap();
    sealed
        .targets
        .iter()
        .map(|target| match &target.binding {
            TargetBinding::File(file) => file
                .root_path
                .to_path_buf()
                .join(file.relative_entry.to_path_buf()),
            other => panic!("{other:?}"),
        })
        .collect()
}

#[test]
fn the_default_selection_has_the_bundle_and_the_identifier_and_group_entries() {
    let world = World::new();
    let plan = world
        .plan("com.example.App", &UninstallSelection::default())
        .unwrap();
    let paths: Vec<PathBuf> = target_paths(&plan);
    assert_eq!(paths[0], world.bundle);
    let library = |relative: &str| world.fixture.library(relative);
    assert_eq!(
        paths[1..],
        [
            library("Containers/com.example.App"),
            library("Caches/com.example.App"),
            library("Preferences/com.example.App.plist"),
            library("Group Containers/group.com.example"),
        ]
    );
    // The `name_only` entry is listed and not selected.
    let weak = plan
        .entries
        .iter()
        .find(|entry| entry.evidence == EvidenceClass::NameOnly)
        .unwrap();
    assert!(!weak.selected);
    assert_eq!(weak.refusal, None);
    let sealed = plan.outcome.plan.as_ref().unwrap();
    assert_eq!(
        sealed.uninstall.as_ref().unwrap().bundle.to_path_buf(),
        world.bundle
    );
    // The same plan by the bundle path.
    let by_path = world
        .plan(
            world.bundle.to_str().unwrap(),
            &UninstallSelection::default(),
        )
        .unwrap();
    assert_eq!(target_paths(&by_path), paths);
}

#[test]
fn a_name_only_entry_needs_an_explicit_selection_and_a_default_can_be_left_out() {
    let world = World::new();
    let weak: PathBuf = world.fixture.library("Application Support/Example");
    let caches: PathBuf = world.fixture.library("Caches/com.example.App");
    let plan = world
        .plan(
            "com.example.App",
            &UninstallSelection {
                with: vec![weak.clone()],
                without: vec![caches.clone()],
            },
        )
        .unwrap();
    let paths: Vec<PathBuf> = target_paths(&plan);
    assert!(paths.contains(&weak));
    assert!(!paths.contains(&caches));
    assert_eq!(
        code(world.plan(
            "com.example.App",
            &UninstallSelection {
                with: vec![world.fixture.home.join("Documents")],
                without: Vec::new(),
            },
        )),
        ("entry_not_found", None)
    );
}

#[test]
fn a_shared_group_container_is_refused() {
    let mut world = World::new();
    let other: PathBuf = world.fixture.applications.join("Other.app");
    make_bundle(&other, Some("com.example.Other"), "Other");
    world.signatures.0.insert(
        other,
        SignatureReading::Read {
            team_identifier: Some("ABCDE12345".to_owned()),
            platform: false,
            app_groups: vec!["group.com.example".to_owned()],
        },
    );
    let group: PathBuf = world.fixture.library("Group Containers/group.com.example");
    let plan = world
        .plan("com.example.App", &UninstallSelection::default())
        .unwrap();
    assert!(!target_paths(&plan).contains(&group));
    let entry = plan
        .entries
        .iter()
        .find(|entry| entry.path == group)
        .unwrap();
    assert_eq!(entry.refusal, Some("group_container_shared"));
    assert_eq!(
        code(world.plan(
            "com.example.App",
            &UninstallSelection {
                with: vec![group],
                without: Vec::new(),
            },
        )),
        ("entry_refused", Some("group_container_shared"))
    );
}

#[test]
fn a_running_application_is_refused_and_not_stopped() {
    let world = World::new();
    world.environment.set_use(FixtureUse::InUse);
    assert_eq!(
        code(world.plan("com.example.App", &UninstallSelection::default())),
        ("application_running", None)
    );
    world.environment.set_use(FixtureUse::Unknown);
    assert_eq!(
        code(world.plan("com.example.App", &UninstallSelection::default())),
        ("application_use_unknown", None)
    );
}

#[test]
fn protected_and_not_movable_applications_are_refused() {
    let world = World::new();
    make_bundle(
        &world.fixture.applications.join("Notes.app"),
        Some("com.apple.Notes"),
        "Notes",
    );
    make_bundle(
        &world.fixture.applications.join("Svalnir.app"),
        Some("dev.po4yka.svalnir"),
        "Svalnir",
    );
    let store: PathBuf = world.fixture.applications.join("Store.app");
    make_bundle(&store, Some("com.example.Store"), "Store");
    std::fs::create_dir_all(store.join("Contents/_MASReceipt")).unwrap();
    std::fs::write(store.join("Contents/_MASReceipt/receipt"), b"r").unwrap();
    make_bundle(
        &world.fixture.applications.join("NoInfo.app"),
        None,
        "NoInfo",
    );
    for name in ["com.apple.Notes", "dev.po4yka.svalnir"] {
        assert_eq!(
            code(world.plan(name, &UninstallSelection::default())),
            ("application_protected", None),
            "{name}"
        );
    }
    assert_eq!(
        code(world.plan("com.example.Store", &UninstallSelection::default())),
        ("application_not_movable", Some("app_store_application"))
    );
    // A bundle with no identifier is found by its path and is refused.
    let no_info: PathBuf = world.fixture.applications.join("NoInfo.app");
    assert_eq!(
        code(world.plan(no_info.to_str().unwrap(), &UninstallSelection::default())),
        ("application_protected", None)
    );
    assert_eq!(
        code(world.plan("com.example.Missing", &UninstallSelection::default())),
        ("application_not_found", None)
    );
}

#[test]
fn guarded_entries_are_refused_without_full_disk_access() {
    let mut world = World::new();
    world.access = FullDiskAccess::NotGranted;
    let plan = world
        .plan("com.example.App", &UninstallSelection::default())
        .unwrap();
    let container: PathBuf = world.fixture.library("Containers/com.example.App");
    assert!(!target_paths(&plan).contains(&container));
    let entry = plan
        .entries
        .iter()
        .find(|entry| entry.path == container)
        .unwrap();
    assert_eq!(entry.refusal, Some("access_not_granted"));
}

/// A review finding: two bundles with one identifier share the data of the
/// identifier, so a plan of one of them moves none of it.
#[test]
fn a_duplicate_identifier_keeps_the_data_of_the_copy_that_stays() {
    let world = World::new();
    let copy: PathBuf = world.fixture.applications.join("Example Beta.app");
    make_bundle(&copy, Some("com.example.App"), "Example");
    assert_eq!(
        code(world.plan("com.example.App", &UninstallSelection::default())),
        ("application_ambiguous", None)
    );
    let plan = world
        .plan(
            world.bundle.to_str().unwrap(),
            &UninstallSelection::default(),
        )
        .unwrap();
    let paths: Vec<PathBuf> = target_paths(&plan);
    assert!(
        !paths.contains(&world.fixture.library("Caches/com.example.App")),
        "{paths:?}"
    );
    for entry in plan
        .entries
        .iter()
        .filter(|entry| entry.evidence != EvidenceClass::AppGroup)
    {
        assert_eq!(entry.refusal, Some("identifier_shared"), "{entry:?}");
    }
}

/// A review finding: a bundle whose signature cannot be read can declare
/// the group, so the group container is not moved.
#[test]
fn an_unreadable_signature_makes_the_groups_unknown() {
    let mut world = World::new();
    let other: PathBuf = world.fixture.applications.join("Other.app");
    make_bundle(&other, Some("com.example.Other"), "Other");
    world.signatures.0.insert(
        other,
        SignatureReading::Unavailable {
            status: Some(-1),
            reason: "signature_query_failed",
        },
    );
    let plan = world
        .plan("com.example.App", &UninstallSelection::default())
        .unwrap();
    let group: PathBuf = world.fixture.library("Group Containers/group.com.example");
    assert!(!target_paths(&plan).contains(&group));
    let entry = plan
        .entries
        .iter()
        .find(|entry| entry.path == group)
        .unwrap();
    assert_eq!(entry.refusal, Some("group_container_unknown"));
}

#[test]
fn unknown_bundle_identity_keeps_data_in_place() {
    let world = World::new();
    make_bundle(&world.fixture.applications.join("Other.app"), None, "Other");
    let plan = world
        .plan("com.example.App", &UninstallSelection::default())
        .unwrap();
    assert_eq!(target_paths(&plan), [world.bundle]);
    assert!(
        plan.entries
            .iter()
            .any(|entry| entry.refusal == Some("inventory_incomplete"))
    );
}
