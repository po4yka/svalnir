use std::fs;
use std::path::PathBuf;

use svalnir_core::config::{ValidatedConfig, parse_and_validate};
use svalnir_core::file::LosslessPath;
use svalnir_core::process::Uid;
use tempfile::TempDir;

use super::*;
use crate::client::cleanup::MiseRequest;
use crate::client::cleanup::summary::{SummaryInputs, inspect_each_rule};
use crate::rules::fixture::{FixtureEnvironment, FixtureUse};
use crate::rules::{DiscoveryHost, ReviewedRules};
use crate::scan::CancellationToken;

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
        let home = Self {
            _directory: directory,
            path: home,
            state,
            principal,
        };
        home.write(".hex/packages/hexpm/jason-1.4.tar", &[7_u8; 4096]);
        home.write(".hex/hex.config", b"api_key");
        home.write("Documents/report.txt", b"text");
        home.write("Other/notes.txt", b"text");
        home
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

    fn explain(&self, relative: &str, uses: FixtureUse) -> PathExplanation {
        let registry: ReviewedRules = ReviewedRules::new().unwrap();
        let config: ValidatedConfig = parse_and_validate("schema_version = 1\n")
            .result
            .unwrap_or_else(|_| panic!("the template is valid"));
        let host: DiscoveryHost = self.host();
        let environment: FixtureEnvironment = FixtureEnvironment::days_later(30);
        environment.set_use(uses);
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
        let records = inspect_each_rule(&inputs, &CancellationToken::new())
            .unwrap_or_else(|_| panic!("the summary was not cancelled"));
        let path: LosslessPath = LosslessPath::from_path(&self.path.join(relative)).unwrap();
        explain(path, &records, &host.locations, &config)
    }
}

fn predicate(claim: &Claim, number: u8) -> &PredicateResult {
    &claim.predicates[usize::from(number) - 1]
}

#[test]
fn a_unit_has_each_predicate_with_its_result_and_reason() {
    let home = Home::new();
    let explanation = home.explain(".hex/packages/hexpm", FixtureUse::NotInUse);
    assert_eq!(explanation.claims.len(), 1, "{explanation:?}");
    let claim: &Claim = &explanation.claims[0];
    assert_eq!(claim.rule, "hex.packages");
    assert_eq!(claim.relation, ClaimRelation::Unit);
    assert_eq!(claim.kind, RuleKind::Clear);
    assert_eq!(claim.predicates.len(), 10);
    let numbers: Vec<u8> = claim.predicates.iter().map(|entry| entry.number).collect();
    assert_eq!(numbers, (1..=10).collect::<Vec<u8>>());
    assert!(
        claim
            .predicates
            .iter()
            .all(|entry| !entry.reason.is_empty())
    );
    assert_eq!(
        predicate(claim, 1).predicate,
        EligibilityPredicate::RuleSupportsLayout
    );
    // A proposed rule permits no mode now.
    assert!(claim.modes.iter().all(|mode| !mode.permitted), "{claim:?}");
    assert_eq!(explanation.protection.catalog, "not_protected");
    assert_eq!(explanation.protection.configuration.len(), 0);
}

#[test]
fn a_path_in_a_unit_names_the_unit_that_holds_it() {
    let home = Home::new();
    let explanation = home.explain(".hex/packages/hexpm/jason-1.4.tar", FixtureUse::NotInUse);
    assert_eq!(explanation.claims.len(), 1, "{explanation:?}");
    let claim: &Claim = &explanation.claims[0];
    assert_eq!(claim.relation, ClaimRelation::InsideUnit);
    assert!(
        claim
            .unit
            .as_utf8()
            .is_some_and(|unit| unit.ends_with(".hex/packages/hexpm"))
    );
}

#[test]
fn a_unit_that_a_process_can_use_fails_the_protocol_predicate() {
    let home = Home::new();
    // A process of the user that cannot be read can use each unit.
    let explanation = home.explain(".hex/packages/hexpm", FixtureUse::Unknown);
    assert_eq!(explanation.claims.len(), 1, "{explanation:?}");
    let claim: &Claim = &explanation.claims[0];
    let protocols: &PredicateResult = predicate(claim, 6);
    assert_eq!(protocols.predicate, EligibilityPredicate::ProtocolsValid);
    assert_eq!(protocols.result, Fact::Unknown, "{claim:?}");
    assert_eq!(protocols.reason, "unit_use_unknown");
    let serialized: String = serde_json::to_string(&explanation).unwrap();
    // The fixture process has no argument in the output.
    assert!(!serialized.contains("--"), "{serialized}");
}

#[test]
fn a_protected_path_has_its_protections_and_no_claim() {
    let home = Home::new();
    let explanation = home.explain("Documents/report.txt", FixtureUse::NotInUse);
    assert_eq!(explanation.claims.len(), 0);
    assert_eq!(explanation.protection.configuration.len(), 1);
    let protection: &ConfiguredProtection = &explanation.protection.configuration[0];
    assert_eq!(protection.path, "~/Documents");
    assert_eq!(protection.scope, ProtectionScope::ManualAndAutomatic);
    assert_eq!(protection.relation, ProtectionRelation::Covers);
    let state = home.explain("Library/Application Support/Svalnir", FixtureUse::NotInUse);
    assert_eq!(state.protection.catalog, "protected");
}

#[test]
fn a_path_that_no_rule_claims_says_so() {
    let home = Home::new();
    let explanation = home.explain("Other/notes.txt", FixtureUse::NotInUse);
    assert_eq!(explanation.claims.len(), 0);
    assert_eq!(explanation.units_below, 0);
    assert_eq!(explanation.protection.catalog, "not_protected");
    // The two rules with no search root are named as not inspected.
    assert!(
        explanation
            .rules_not_inspected
            .contains(&"project.dependency-directory".to_owned())
    );
    let parent = home.explain(".hex", FixtureUse::NotInUse);
    assert_eq!(parent.claims.len(), 0);
    assert_eq!(parent.units_below, 1);
}

#[test]
fn each_reason_of_an_inspection_names_one_predicate() {
    use EligibilityPredicate as P;
    for (reason, expected) in [
        ("unit_in_use", P::ProtocolsValid),
        ("protected_child", P::NoExclusionOverlap),
        ("nested_repository", P::Regenerable),
        ("hard_linked", P::UnitAndChargeKnown),
        ("root_protected", P::WithinAuthorizedScope),
        ("wrong_owner", P::IdentityMatches),
        ("retention_not_elapsed", P::AgeAndInactivity),
        ("unsupported_layout", P::RuleSupportsLayout),
        ("access_denied", P::ResourcesAvailable),
    ] {
        assert_eq!(reason_predicate(reason), Some(expected), "{reason}");
    }
    assert_eq!(reason_predicate("a_reason_of_the_future"), None);
}
