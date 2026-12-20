use std::fs;
use std::path::{Path, PathBuf};

use svalnir_core::config::{ValidatedConfig, parse_and_validate};
use svalnir_core::process::Uid;
use svalnir_core::quantity::Bytes;
use svalnir_core::rule::Rule;
use tempfile::TempDir;

use super::*;
use crate::protection::ProtectedLocations;
use crate::rules::fixture::{
    FixtureEnvironment, automatic_eviction_validated, manual_action_validated,
};

struct Home {
    _directory: TempDir,
    path: PathBuf,
    state: PathBuf,
    principal: Uid,
}

impl Home {
    fn new() -> Self {
        use std::os::unix::fs::MetadataExt as _;

        let directory: TempDir = tempfile::tempdir().unwrap();
        let base: PathBuf = fs::canonicalize(directory.path()).unwrap();
        let home: PathBuf = base.join("home");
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

    fn write(&self, relative: &str, content: &[u8]) {
        let path: PathBuf = self.path.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
    }

    fn host(&self) -> DiscoveryHost {
        DiscoveryHost {
            principal: self.principal,
            locations: ProtectedLocations::resolve(Some(&self.path), Some(&self.state)),
            user_exclusions: Vec::new(),
            cache_locations: Vec::new(),
            system_root: self.path.join("system"),
            full_disk_access: crate::scan::FullDiskAccess::Unknown,
        }
    }
}

fn config(text: &str) -> ValidatedConfig {
    parse_and_validate(text)
        .result
        .unwrap_or_else(|_| panic!("the fixture configuration is not valid: {text}"))
}

fn template() -> ValidatedConfig {
    config("schema_version = 1\n")
}

fn records(registry: &ReviewedRules, home: &Home, config: &ValidatedConfig) -> Vec<RuleRecord> {
    let host: DiscoveryHost = home.host();
    let environment: FixtureEnvironment = FixtureEnvironment::days_later(30);
    let inputs: SummaryInputs<'_> = SummaryInputs {
        registry,
        config,
        host: &host,
        environment: &environment,
        mise: MiseRequest {
            read: false,
            state_home: None,
            config_home: None,
        },
    };
    inspect_each_rule(&inputs, &CancellationToken::new())
        .unwrap_or_else(|_| panic!("the summary was not cancelled"))
}

fn row<'a>(summary: &'a InspectionSummary, rule: &str) -> &'a SummaryRow {
    summary
        .rows
        .iter()
        .find(|row| row.rule == rule)
        .unwrap_or_else(|| panic!("no row for {rule}"))
}

#[test]
fn each_registered_rule_has_one_row_and_a_failure_does_not_stop_the_others() {
    let home = Home::new();
    home.write(".hex/packages/hexpm/jason-1.4.tar", &[7_u8; 4096]);
    home.write(".hex/hex.config", b"api_key");
    let registry: ReviewedRules = ReviewedRules::new().unwrap();
    let summary: InspectionSummary = summarize(&records(&registry, &home, &template()));

    let registered: Vec<String> = registry
        .rules()
        .iter()
        .map(|rule| rule.reference.id.as_str().to_owned())
        .collect();
    let rows: Vec<String> = summary.rows.iter().map(|row| row.rule.clone()).collect();
    assert_eq!(rows, registered, "one row for each rule, in the sequence");

    // With no search root the two rules that search projects fail; the
    // rules after them are still inspected.
    for rule in [PROJECT_RULE_ID, "git.linked-worktree"] {
        let failed = row(&summary, rule);
        assert!(
            matches!(&failed.status, InspectionStatus::Failed { error } if error.code == "no_search_roots"),
            "{rule}: {failed:?}"
        );
        assert!(!failed.complete);
        assert_eq!(
            failed.root,
            RootSummary::None {
                reason: "no_search_roots".to_owned()
            }
        );
    }
    let hex = row(&summary, "hex.packages");
    assert_eq!(hex.status, InspectionStatus::Inspected);
    assert_eq!(hex.kind, RuleKind::Clear);
    assert_eq!(hex.units, 1, "{hex:?}");
    assert!(matches!(hex.root, RootSummary::Resolved { .. }), "{hex:?}");
    for rule in ["xcode.inactive-derived-data", "svalnir.expired-temporary"] {
        assert_eq!(
            row(&summary, rule).status,
            InspectionStatus::Inspected,
            "{rule}"
        );
    }
    // `simulator.devices` has the owner operations of revision `r2`, so its
    // row is the inspection of the main command.
    let simulator = row(&summary, "simulator.devices");
    assert_ne!(simulator.status, InspectionStatus::NotAvailable);
    assert_eq!(simulator.kind, RuleKind::OwnerPrune);
    // A released build: each rule is `proposed`.
    assert!(summary.rows.iter().all(|row| row.lifecycle == "proposed"));
    assert!(
        summary
            .rows
            .iter()
            .all(|row| row.mode_class == ModeClass::InspectionOnly)
    );
    assert_eq!(summary.estimate_label, "estimate");
    let classes: Vec<ModeClass> = summary
        .totals
        .iter()
        .map(|total| total.mode_class)
        .collect();
    assert_eq!(classes, ModeClass::ALL.to_vec());
    let inspection_only = &summary.totals[4];
    assert_eq!(inspection_only.rules, summary.rows.len());
    assert_eq!(
        inspection_only.reclaim_estimate_bytes,
        summary
            .rows
            .iter()
            .map(|row| row.reclaim_estimate_bytes)
            .sum::<u64>()
    );
    // The inspection removes nothing.
    assert!(home.path.join(".hex/packages/hexpm/jason-1.4.tar").exists());
}

#[test]
fn a_cancelled_summary_has_no_result() {
    let home = Home::new();
    let registry: ReviewedRules = ReviewedRules::new().unwrap();
    let host: DiscoveryHost = home.host();
    let environment: FixtureEnvironment = FixtureEnvironment::days_later(30);
    let config: ValidatedConfig = template();
    let inputs: SummaryInputs<'_> = SummaryInputs {
        registry: &registry,
        config: &config,
        host: &host,
        environment: &environment,
        mise: MiseRequest {
            read: false,
            state_home: None,
            config_home: None,
        },
    };
    let cancel: CancellationToken = CancellationToken::new();
    cancel.cancel();
    assert_eq!(
        inspect_each_rule(&inputs, &cancel).err(),
        Some(SummaryCancelled)
    );
}

fn rule<'a>(registry: &'a ReviewedRules, id: &str) -> &'a Rule {
    registry
        .rules()
        .into_iter()
        .find(|rule| rule.reference.id.as_str() == id)
        .unwrap_or_else(|| panic!("no rule {id}"))
}

#[test]
fn each_kind_and_mode_class_follows_the_lifecycle_state() {
    let released: ReviewedRules = ReviewedRules::new().unwrap();
    let manual: ReviewedRules =
        ReviewedRules::with_fixture_lifecycle(&manual_action_validated()).unwrap();
    let config: ValidatedConfig = template();
    let cases: [(&str, RuleKind, ModeClass); 6] = [
        (PROJECT_RULE_ID, RuleKind::Evict, ModeClass::ManualEviction),
        (
            "hex.packages",
            RuleKind::Clear,
            ModeClass::ManualEvictionWithConsent,
        ),
        (
            "go.build-cache",
            RuleKind::OwnerClear,
            ModeClass::OwnerOperation,
        ),
        (
            "cocoapods.cache",
            RuleKind::InspectionOnly,
            ModeClass::InspectionOnly,
        ),
        (
            "git.linked-worktree",
            RuleKind::InspectionOnly,
            ModeClass::InspectionOnly,
        ),
        (
            "xcode.inactive-derived-data",
            RuleKind::Evict,
            ModeClass::ManualEviction,
        ),
    ];
    for (id, kind, class) in cases {
        assert_eq!(rule_kind(&manual, rule(&manual, id)), kind, "{id}");
        assert_eq!(
            mode_class(&manual, rule(&manual, id), &config),
            class,
            "{id}"
        );
        assert_eq!(
            mode_class(&released, rule(&released, id), &config),
            ModeClass::InspectionOnly,
            "a proposed rule: {id}"
        );
    }
    assert_eq!(lifecycle_text(rule(&released, "hex.packages")), "proposed");
    assert_eq!(
        lifecycle_text(rule(&manual, "hex.packages")),
        "manual_action_validated"
    );
}

#[test]
fn the_automatic_class_needs_a_guard_that_approves_the_rule() {
    let automatic: ReviewedRules =
        ReviewedRules::with_fixture_lifecycle(&automatic_eviction_validated()).unwrap();
    let id: &str = "xcode.inactive-derived-data";
    let approved: ValidatedConfig = config(
        "schema_version = 1\n[disk_guard]\nenabled = true\napproved_rules = [\"xcode.inactive-derived-data\"]\n",
    );
    let not_requested: ValidatedConfig = config(
        "schema_version = 1\n[disk_guard]\nenabled = false\napproved_rules = [\"xcode.inactive-derived-data\"]\n",
    );
    assert_eq!(
        mode_class(&automatic, rule(&automatic, id), &approved),
        ModeClass::Automatic
    );
    assert_eq!(
        mode_class(&automatic, rule(&automatic, id), &not_requested),
        ModeClass::ManualEviction
    );
    assert_eq!(
        mode_class(&automatic, rule(&automatic, id), &template()),
        ModeClass::ManualEviction
    );
}

fn unit(path: &str, reclaim: Option<(u64, ReclaimBasis)>, refused: bool) -> UnitRecord {
    UnitRecord {
        path: Path::new(path).to_path_buf(),
        layout: None,
        reclaim: reclaim.map(|(bytes, basis)| UnitReclaim {
            bytes: Bytes::new(bytes),
            basis,
        }),
        shared_bytes: Some(Bytes::new(10)),
        refusals: if refused {
            vec!["unit_in_use".to_owned()]
        } else {
            Vec::new()
        },
        eligibility: None,
        partial: false,
    }
}

#[test]
fn the_sums_count_the_eligible_units_and_keep_the_shared_bytes_apart() {
    let registry: ReviewedRules = ReviewedRules::new().unwrap();
    let record = RuleRecord {
        rule: rule(&registry, "hex.packages").clone(),
        kind: RuleKind::Clear,
        mode_class: ModeClass::ManualEvictionWithConsent,
        lifecycle: "manual_action_validated".to_owned(),
        status: InspectionStatus::Inspected,
        roots: vec![RootRecord {
            path: Some(PathBuf::from("/fixture/root")),
            problem: None,
        }],
        units: vec![
            unit(
                "/fixture/root/a",
                Some((100, ReclaimBasis::PrivateAllocated)),
                false,
            ),
            unit(
                "/fixture/root/b",
                Some((50, ReclaimBasis::AllocatedUpperBound)),
                false,
            ),
            unit(
                "/fixture/root/c",
                Some((1000, ReclaimBasis::PrivateAllocated)),
                true,
            ),
            unit("/fixture/root/d", None, false),
        ],
        complete: true,
    };
    let summary: InspectionSummary = summarize(std::slice::from_ref(&record));
    let row: &SummaryRow = &summary.rows[0];
    assert_eq!(row.units, 4);
    assert_eq!(row.eligible_units, 3);
    // The refused unit adds nothing; a unit with no figure adds nothing.
    assert_eq!(row.reclaim_estimate_bytes, 150);
    assert_eq!(row.upper_bound_units, 1);
    assert_eq!(row.units_without_figure, 1);
    assert_eq!(row.shared_bytes, 30);
    let total: &ModeClassTotal = &summary.totals[2];
    assert_eq!(total.mode_class, ModeClass::ManualEvictionWithConsent);
    assert_eq!(total.rules, 1);
    assert_eq!(total.units, 4);
    assert_eq!(total.reclaim_estimate_bytes, 150);
    assert_eq!(total.shared_bytes, 30);
    assert!(summary.totals[0].rules == 0 && summary.totals[4].rules == 0);
    let json: serde_json::Value = serde_json::to_value(&summary).unwrap();
    assert_eq!(json["rows"][0]["kind"], "clear");
    assert_eq!(json["rows"][0]["status"]["state"], "inspected");
    assert_eq!(json["rows"][0]["root"]["state"], "resolved");
    assert_eq!(
        json["totals"][2]["mode_class"],
        "manual_eviction_with_consent"
    );
}

#[test]
fn proposed_xcode_units_can_be_measured_but_cannot_be_evicted() {
    use crate::rules::fixture::{derived_data_root, write_project, write_workspace};
    let home = Home::new();
    let root = derived_data_root(&home.path);
    fs::create_dir_all(&root).unwrap();
    let project = write_workspace(&home.path.join("src"), "App").unwrap();
    write_project(&root, "App-abcdefghijklmnopqrstuvwxyzab", &project).unwrap();
    let registry = ReviewedRules::new().unwrap();
    let records = records(&registry, &home, &template());
    let record = records
        .iter()
        .find(|record| record.rule.reference.id.as_str() == "xcode.inactive-derived-data")
        .unwrap();
    assert_eq!(record.status, InspectionStatus::Inspected);
    assert_eq!(record.mode_class, ModeClass::InspectionOnly);
    assert!(
        record.units.iter().any(|unit| unit.reclaim.is_some()),
        "{record:?}"
    );
    assert!(root.exists());
}

#[test]
fn growth_binds_the_real_root_set_revision_and_measurement_settings() {
    let home = Home::new();
    let registry = ReviewedRules::new().unwrap();
    let mut record = RuleRecord {
        rule: rule(&registry, PROJECT_RULE_ID).clone(),
        kind: RuleKind::Evict,
        mode_class: ModeClass::InspectionOnly,
        lifecycle: "proposed".to_owned(),
        status: InspectionStatus::Inspected,
        roots: Vec::new(),
        units: vec![unit(
            "generated",
            Some((10, ReclaimBasis::PrivateAllocated)),
            false,
        )],
        complete: true,
    };
    let options = template();
    let key = |record: &RuleRecord| comparison_key(record, &options).unwrap();
    let first = home.path.join("first");
    let second = home.path.join("second");
    for root in [&first, &second] {
        fs::create_dir(root).unwrap();
        record.roots.push(RootRecord {
            path: Some(root.clone()),
            problem: None,
        });
    }
    let baseline = key(&record);
    record.roots.reverse();
    record.units.push(unit(
        "new",
        Some((20, ReclaimBasis::PrivateAllocated)),
        false,
    ));
    assert_eq!(key(&record), baseline);
    let settings = config("schema_version=1\n[cleanup.projects]\nquiet_period='2d'");
    assert_ne!(comparison_key(&record, &settings).unwrap(), baseline);
    let mut revised = record.clone();
    let mut declaration = revised.rule.into_inner();
    declaration.reference.revision = svalnir_core::id::RuleRevisionId::new("r999").unwrap();
    revised.rule = Rule::new(declaration).unwrap();
    assert_ne!(key(&revised), baseline);
    let mut smaller = record.clone();
    smaller.roots.pop();
    assert_ne!(key(&smaller), baseline);
    fs::rename(&first, home.path.join("moved")).unwrap();
    assert!(comparison_key(&record, &options).is_none());
    fs::create_dir(&first).unwrap();
    assert_ne!(key(&record), baseline);
    let total = |record: &RuleRecord| rule_totals(std::slice::from_ref(record), &options).remove(0);
    assert_eq!(total(&record).unit_bytes, 30);
    assert!(total(&record).complete);
    record.units[0].partial = true;
    assert!(!total(&record).complete);
    record.units[0].partial = false;
    record.units[0].reclaim.as_mut().unwrap().basis = ReclaimBasis::AllocatedUpperBound;
    assert!(!total(&record).complete);
    record.units[1].reclaim.as_mut().unwrap().basis = ReclaimBasis::AllocatedUpperBound;
    assert!(total(&record).complete);
    record.complete = false;
    assert!(!total(&record).complete);
}

#[test]
fn a_bounded_or_unreadable_walk_is_not_a_complete_measurement() {
    use crate::rules::projects::{RootKind, RootSource, SearchRootEntry};
    let entry = SearchRootEntry {
        relative: PathBuf::from("Projects"),
        kind: RootKind::Search,
        source: RootSource::Configuration,
    };
    let mut root = SearchRootReport::of(
        &entry,
        Some(Path::new("/home")),
        SearchRootOutcome::Examined(SearchCompletion::Complete),
    );
    assert!(search_root_record(&root).unwrap().problem.is_none());
    root.unreadable_directories = 1;
    assert_eq!(
        search_root_record(&root).unwrap().problem.as_deref(),
        Some("incomplete_search")
    );
    root.unreadable_directories = 0;
    for end in [
        SearchCompletion::DepthLimitReached,
        SearchCompletion::UnitLimitReached,
        SearchCompletion::DirectoryLimitReached,
        SearchCompletion::DeadlineReached,
        SearchCompletion::Cancelled,
    ] {
        root.outcome = SearchRootOutcome::Examined(end);
        assert_eq!(
            search_root_record(&root).unwrap().problem.as_deref(),
            Some("incomplete_search")
        );
    }
}

#[test]
fn a_nested_search_root_is_measured_once_and_keeps_the_growth_baseline() {
    let home = Home::new();
    let registry = ReviewedRules::new().unwrap();
    let options = config("schema_version=1\n[cleanup.projects]\nsearch_roots=['Code/app','Code']");
    fs::create_dir_all(home.path.join("Code/app")).unwrap();
    let inspections = records(&registry, &home, &options);
    let project = inspections
        .iter()
        .find(|row| row.rule.reference.id.as_str() == PROJECT_RULE_ID)
        .unwrap();
    assert_eq!(project.roots.len(), 1);
    assert_eq!(project.roots[0].path, Some(home.path.join("Code")));
    let total = &rule_totals(std::slice::from_ref(project), &options)[0];
    assert!(total.complete, "{project:?}");
    assert_eq!(total.units, 0);
    assert_eq!(total.unit_bytes, 0);
}

#[test]
fn empty_measurements_compare_with_either_basis_without_joining_different_estimates() {
    use crate::store::{InspectionSource, Store, StoreOptions};
    let home = Home::new();
    let registry = ReviewedRules::new().unwrap();
    let options = config("schema_version=1\n[cleanup.projects]\nsearch_roots=['Code']");
    fs::create_dir(home.path.join("Code")).unwrap();
    let mut project = records(&registry, &home, &options)
        .into_iter()
        .find(|row| row.rule.reference.id.as_str() == PROJECT_RULE_ID)
        .unwrap();
    let mut store = Store::open_in_memory(&StoreOptions::default()).unwrap();
    let private = ReclaimBasis::PrivateAllocated;
    let allocated = ReclaimBasis::AllocatedUpperBound;
    for (at, estimate, expected) in [
        (0, None, None),
        (3600, Some((10, private)), Some((0, 10))),
        (7200, None, Some((0, 0))),
        (10800, Some((50, allocated)), Some((7200, 50))),
        (14400, None, Some((7200, 0))),
        (18000, Some((80, allocated)), Some((7200, 80))),
        (21600, Some((0, private)), None),
        (25200, Some((100, allocated)), None),
        (28800, None, Some((25200, -100))),
    ] {
        project.units = estimate
            .into_iter()
            .map(|value| unit("cache", Some(value), false))
            .collect();
        let totals = rule_totals(std::slice::from_ref(&project), &options);
        assert!(
            store
                .record_rule_totals(at, InspectionSource::Scheduled, &totals)
                .unwrap()
        );
        let growth = store.rule_growth(0, at).unwrap();
        assert_eq!(
            growth
                .first()
                .map(|row| (row.first_unix_s, row.growth_bytes)),
            expected,
            "at {at}"
        );
    }
}
