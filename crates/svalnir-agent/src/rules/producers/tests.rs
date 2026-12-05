//! Fixture tests of the rules with an owner operation. Each test makes a
//! home directory in a temporary directory. No test runs a producer tool
//! or reads a cache of the host: the executable of a binding is a test
//! script of `/bin/sh` that the test writes.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use svalnir_core::action::{Check, OwnerOperationBound, OwnerOperationKind, is_denied_environment};
use svalnir_core::process::Uid;
use svalnir_core::rule::owner::ParameterPart;
use svalnir_core::rule::{LifecycleState, RuleMode, RuleRegistry};
use tempfile::TempDir;

use super::{
    BindingFacts, EXTENDED_RULE_REVISION, GuardOutcome, HOMEBREW_ENV_OVERRIDES, OWN_RULE_REVISION,
    OWNER_SCOPE_UNMARKED, PRODUCER_SPECS, Part, ProducerBindError, ProducerBindRequest,
    ProducerRule, homebrew_system_env, homebrew_user_env, mise_tracked_configs,
    mise_tracked_configs_with, scope_evidence,
};
use crate::executor::owner::{ScopeLimits, examine_program};
use crate::platform::volume::locality::MountTable;
use crate::platform::volume::raw::{MOUNT_FLAG_LOCAL, RawMount};
use crate::protection::ProtectedLocations;
use crate::rules::ReviewedRules;
use crate::rules::caches::{CacheLocationEntry, InspectionHost, RootOutcome, RootResolution};
use crate::rules::fixture::{manual_action_validated, write_owner_script};
use crate::rules::owner_operation::{OwnerBindError, binding_agrees};
use crate::rules::owner_operation::{canonical_interpreters, canonical_locations};
use crate::scan::{CancellationToken, WallScanClock};
use svalnir_core::observation::UnavailableReason;

/// A home directory in a temporary directory, with a directory of test
/// scripts beside it.
struct Home {
    _directory: TempDir,
    path: PathBuf,
    tools: PathBuf,
    locations: ProtectedLocations,
    principal: Uid,
}

impl Home {
    fn new() -> Self {
        let directory: TempDir = TempDir::new().unwrap();
        let base: PathBuf = fs::canonicalize(directory.path()).unwrap();
        let path: PathBuf = base.join("home");
        let state: PathBuf = path.join("Library/Application Support/Svalnir");
        fs::create_dir_all(&state).unwrap();
        let tools: PathBuf = base.join("tools");
        fs::create_dir(&tools).unwrap();
        let principal: Uid = Uid::new(fs::metadata(&path).unwrap().uid());
        Self {
            locations: ProtectedLocations::from_resolved(Some(path.clone()), Some(state)),
            _directory: directory,
            path,
            tools,
            principal,
        }
    }

    fn write(&self, relative: &str, content: &[u8]) -> PathBuf {
        let path: PathBuf = self.path.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        path
    }

    fn host(&self) -> InspectionHost<'_> {
        InspectionHost {
            principal: self.principal,
            locations: &self.locations,
            user_exclusions: &[],
            cache_locations: &[],
            full_disk_access: crate::scan::FullDiskAccess::Unknown,
        }
    }

    /// The host with the configured location `path` of the rule `rule`.
    fn host_with<'a>(&'a self, entries: &'a [CacheLocationEntry]) -> InspectionHost<'a> {
        InspectionHost {
            cache_locations: entries,
            ..self.host()
        }
    }

    /// A registry whose rules with an owner operation have the test
    /// scripts of this home and a lifecycle state that permits a manual
    /// action.
    fn registry(&self) -> ReviewedRules {
        ReviewedRules::with_fixture_lifecycle(&manual_action_validated())
            .unwrap()
            .with_owner_fixture_executables(&self.tools)
            .unwrap()
    }

    fn request(&self, include_clear: bool) -> ProducerBindRequest<'_> {
        ProducerBindRequest {
            host: self.host(),
            include_clear,
            max_executable_bytes: 1 << 20,
            scope_limits: ScopeLimits::default(),
            selected: None,
            estimate_tool: None,
        }
    }
}

fn bind(
    rule: &ProducerRule,
    home: &Home,
    include_clear: bool,
) -> Result<super::ProducerBinding, ProducerBindError> {
    rule.bind(
        &home.request(include_clear),
        &CancellationToken::new(),
        &WallScanClock,
    )
}

#[test]
fn each_declaration_is_complete_and_has_fixed_arguments() {
    let registry: ReviewedRules = ReviewedRules::new().unwrap();
    assert_eq!(registry.producers().len(), PRODUCER_SPECS.len());
    for producer in registry.producers() {
        let spec = producer.spec();
        let operation = producer.operation();
        assert_eq!(operation.check(), Ok(()), "{}", spec.id);
        assert_eq!(operation.rule, producer.rule().reference, "{}", spec.id);
        // One command of the kind of the rule, with the bound of the
        // review, and one more for a selected child.
        assert_eq!(
            operation.commands.len(),
            1 + usize::from(spec.selected.is_some()),
            "{}",
            spec.id
        );
        let command = operation.command(spec.kind).unwrap();
        assert_eq!(command.bound, spec.bound, "{}", spec.id);
        // Each argument is literal text or the scope root: no value of
        // user input and no home directory in the argument vector.
        assert!(
            command.arguments.iter().all(|part| matches!(
                part,
                ParameterPart::Literal(_) | ParameterPart::ScopeRoot | ParameterPart::Selection
            )),
            "{}",
            spec.id
        );
        // No environment name changes the code that a process loads, and
        // each command has `HOME` and the fixed `PATH`.
        for entry in &operation.environment {
            assert!(!is_denied_environment(&entry.name), "{}", spec.id);
        }
        let names: Vec<&str> = operation
            .environment
            .iter()
            .map(|entry| entry.name.as_str())
            .collect();
        assert!(
            names.contains(&"HOME") && names.contains(&"PATH"),
            "{}",
            spec.id
        );
        // The registry gives the declaration of the exact revision.
        assert_eq!(
            registry.owner_operation(&producer.rule().reference),
            Some(operation),
            "{}",
            spec.id
        );
        // The layout of the scope root is `proposed`, and the rule has the
        // mode of an owner operation and no automatic mode.
        assert_eq!(
            producer.layout().unwrap().lifecycle,
            LifecycleState::Proposed,
            "{}",
            spec.id
        );
        assert!(producer.rule().modes.contains(&RuleMode::ManualEviction));
        assert!(!producer.rule().modes.contains(&RuleMode::AutomaticEviction));
        let revision: &str = if producer.extends() {
            super::extended_revision(spec)
        } else {
            super::own_revision(spec)
        };
        assert_eq!(producer.rule().reference.revision.as_str(), revision);
        if spec.id == "mise.installs" {
            assert_eq!(revision, "r3");
        } else if !producer.extends() {
            assert_eq!(revision, OWN_RULE_REVISION);
        }
        // Only `prune` can have the bound of an automatic plan, and only
        // `uv.cache` has it in this build.
        if spec.bound == OwnerOperationBound::WithinScope {
            assert_eq!(spec.kind, OwnerOperationKind::Prune);
            assert_eq!(spec.id, "uv.cache");
        }
    }
}

#[test]
fn one_identity_has_one_revision_and_the_cache_rules_have_the_new_revision() {
    let registry: ReviewedRules = ReviewedRules::new().unwrap();
    let rules = registry.rules();
    for producer in registry.producers() {
        let id: &str = producer.spec().id;
        let found: Vec<_> = rules
            .iter()
            .filter(|rule| rule.reference.id.as_str() == id)
            .collect();
        assert_eq!(found.len(), 1, "{id}");
        assert_eq!(found[0].reference, producer.rule().reference, "{id}");
    }
    // The inspection of a cache rule reads the new revision.
    let uv = registry.cache("uv.cache").unwrap();
    assert_eq!(
        uv.rule().reference.revision.as_str(),
        EXTENDED_RULE_REVISION
    );
    assert!(
        uv.rule()
            .layouts
            .iter()
            .any(|layout| layout.layout == "uv-cache")
    );
    assert!(
        uv.rule()
            .layouts
            .iter()
            .any(|layout| layout.layout == "uv-cache-root")
    );
    assert_eq!(
        registry
            .owner_tools()
            .homebrew()
            .reference
            .revision
            .as_str(),
        EXTENDED_RULE_REVISION
    );
}

#[test]
fn a_fixture_lifecycle_permits_only_the_manual_owner_operation() {
    let registry: ReviewedRules = ReviewedRules::with_fixture_lifecycle(
        &crate::rules::fixture::automatic_eviction_validated(),
    )
    .unwrap();
    for producer in registry.producers() {
        let layout = producer.layout().unwrap();
        assert!(
            layout.permits(&RuleMode::ManualEviction),
            "{}",
            layout.layout
        );
        assert!(!layout.permits(&RuleMode::AutomaticEviction));
        // The other layouts of a cache rule keep their state, except the
        // layout of a selected child, which an owner operation binds.
        let selected: Option<&str> = producer.spec().selected.map(|selected| selected.layout);
        for other in &producer.rule().layouts {
            if Some(other.layout.as_str()) == selected {
                assert!(other.permits(&RuleMode::ManualEviction));
                assert!(!other.permits(&RuleMode::AutomaticEviction));
            } else if other.layout != layout.layout {
                assert_eq!(other.lifecycle, LifecycleState::Proposed);
            }
        }
    }
    // The cache module has the same declaration.
    let uv = registry.cache("uv.cache").unwrap().rule();
    assert_eq!(uv, registry.producer("uv.cache").unwrap().rule());
}

#[test]
fn the_scope_root_comes_from_the_configuration_of_the_producer() {
    let home = Home::new();
    let registry: ReviewedRules = ReviewedRules::new().unwrap();
    let uv = registry.producer("uv.cache").unwrap();
    // No file names a location: the root is the default, and it is absent.
    let report = uv.scope(&home.host());
    assert_eq!(report.resolution, RootResolution::Default);
    assert_eq!(report.path, Some(home.path.join(".cache/uv")));
    assert_eq!(report.outcome, RootOutcome::Absent);
    // The configuration names another location.
    home.write(".config/uv/uv.toml", b"cache-dir = \"~/uv-cache\"\n");
    fs::create_dir(home.path.join("uv-cache")).unwrap();
    // With no marker of uv, the directory is not a scope.
    assert_eq!(
        uv.scope(&home.host()).outcome,
        RootOutcome::Refused(OWNER_SCOPE_UNMARKED)
    );
    home.write(
        "uv-cache/CACHEDIR.TAG",
        b"Signature: 8a477f597d28d172789f06886806bc55\n",
    );
    let report = uv.scope(&home.host());
    assert!(matches!(
        report.resolution,
        RootResolution::Configured { .. }
    ));
    assert_eq!(report.path, Some(home.path.join("uv-cache")));
    assert_eq!(report.outcome, RootOutcome::Examined);
    assert!(report.bound.is_some());
    // A root that is a symbolic link is refused.
    fs::remove_dir_all(home.path.join("uv-cache")).unwrap();
    fs::create_dir(home.path.join("elsewhere")).unwrap();
    symlink(home.path.join("elsewhere"), home.path.join("uv-cache")).unwrap();
    assert!(matches!(
        uv.scope(&home.host()).outcome,
        RootOutcome::Refused(_)
    ));
}

#[test]
fn a_scope_root_in_a_project_or_at_the_home_directory_is_refused() {
    let home = Home::new();
    let registry: ReviewedRules = ReviewedRules::new().unwrap();
    let npm = registry.producer("npm.content-cache").unwrap();
    fs::create_dir_all(home.path.join("work/app/cache")).unwrap();
    fs::create_dir(home.path.join("work/app/.git")).unwrap();
    home.write(".npmrc", b"cache=~/work/app/cache\n");
    assert_eq!(
        npm.scope(&home.host()).outcome,
        RootOutcome::Refused("root_in_project")
    );
    home.write(".npmrc", b"cache=~/\n");
    assert!(matches!(
        npm.scope(&home.host()).outcome,
        RootOutcome::Refused(_) | RootOutcome::NoPath
    ));
}

#[test]
fn the_guard_of_mise_reads_each_tracked_configuration() {
    let home = Home::new();
    // No tracked-configs directory: mise tracks no file.
    assert_eq!(
        mise_tracked_configs(&home.path, home.principal),
        GuardOutcome::Passed { files: 0 }
    );
    let tracked: PathBuf = home.path.join(".local/state/mise/tracked-configs");
    fs::create_dir_all(&tracked).unwrap();
    let good: PathBuf = home.write("work/a/mise.toml", b"[tools]\nnode = \"22\"\n");
    let versions: PathBuf = home.write("work/b/.tool-versions", b"node 22\n");
    symlink(&good, tracked.join("a")).unwrap();
    symlink(&versions, tracked.join("b")).unwrap();
    // A link to a file that is absent in a directory that exists: mise
    // leaves the file of a removed project out.
    fs::create_dir_all(home.path.join("work/gone")).unwrap();
    symlink(home.path.join("work/gone/mise.toml"), tracked.join("c")).unwrap();
    assert_eq!(
        mise_tracked_configs(&home.path, home.principal),
        GuardOutcome::Passed { files: 2 }
    );
    // A file whose directory is absent can be on a volume that is not
    // mounted, so mise cannot load it: the guard refuses.
    let unmounted: PathBuf = PathBuf::from("/Volumes/svalnir-test-absent/app/mise.toml");
    symlink(&unmounted, tracked.join("v")).unwrap();
    assert_eq!(
        mise_tracked_configs(&home.path, home.principal),
        GuardOutcome::Refused {
            reason: "tracked_config_volume_absent",
            path: unmounted,
        }
    );
    fs::remove_file(tracked.join("v")).unwrap();
    // A file that does not parse protects no version, so the guard
    // refuses.
    let broken: PathBuf = home.write("work/d/mise.toml", b"[tools\nnode = 22\n");
    symlink(&broken, tracked.join("d")).unwrap();
    assert_eq!(
        mise_tracked_configs(&home.path, home.principal),
        GuardOutcome::Refused {
            reason: "tracked_config_not_loadable",
            path: broken,
        }
    );
}

/// The table of the host, with each mount reported as not local.
fn no_local_mount() -> Result<MountTable, UnavailableReason> {
    let mounts: Vec<RawMount> = MountTable::read()?
        .mounts()
        .iter()
        .cloned()
        .map(|mut raw| {
            raw.flags &= !MOUNT_FLAG_LOCAL;
            raw
        })
        .collect();
    Ok(MountTable::from_mounts(mounts))
}

fn no_table() -> Result<MountTable, UnavailableReason> {
    Err(UnavailableReason::TransientFailure)
}

#[test]
fn a_tracked_link_to_a_pipe_refuses_the_guard_and_does_not_block() {
    use std::os::unix::ffi::OsStrExt as _;

    let home = Home::new();
    let tracked: PathBuf = home.path.join(".local/state/mise/tracked-configs");
    fs::create_dir_all(&tracked).unwrap();
    let pipe: PathBuf = home.path.join("work/pipe.toml");
    fs::create_dir_all(pipe.parent().unwrap()).unwrap();
    let name = std::ffi::CString::new(pipe.as_os_str().as_bytes()).unwrap();
    // SAFETY: `name` is a valid NUL-terminated path that lives through the call.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    symlink(&pipe, tracked.join("p")).unwrap();
    assert_eq!(
        mise_tracked_configs(&home.path, home.principal),
        GuardOutcome::Refused {
            reason: "tracked_config_not_file",
            path: pipe,
        }
    );
}

#[test]
fn a_tracked_link_below_a_mount_that_is_not_local_refuses_the_guard() {
    let home = Home::new();
    let tracked: PathBuf = home.path.join(".local/state/mise/tracked-configs");
    fs::create_dir_all(&tracked).unwrap();
    let file: PathBuf = home.write("work/a/mise.toml", b"[tools]\nnode = \"22\"\n");
    symlink(&file, tracked.join("a")).unwrap();
    assert_eq!(
        mise_tracked_configs_with(&home.path, home.principal, no_local_mount),
        GuardOutcome::Refused {
            reason: "tracked_config_not_local",
            path: file,
        }
    );
    // A table that cannot be read refuses when a link exists.
    assert!(matches!(
        mise_tracked_configs_with(&home.path, home.principal, no_table),
        GuardOutcome::Refused {
            reason: "tracked_config_mount_table_unavailable",
            ..
        }
    ));
}

#[test]
fn a_guard_that_refuses_gives_no_binding() {
    let home = Home::new();
    let registry: ReviewedRules = home.registry();
    write_owner_script(&home.tools, "mise", "exit 0").unwrap();
    fs::create_dir_all(home.path.join(".local/share/mise/installs/node/22")).unwrap();
    home.write(
        ".local/share/mise/installs/.mise-installs.toml",
        b"[node]\nshort = \"node\"\n",
    );
    let tracked: PathBuf = home.path.join(".local/state/mise/tracked-configs");
    fs::create_dir_all(&tracked).unwrap();
    let broken: PathBuf = home.write("work/mise.toml", b"tools = [\n");
    symlink(&broken, tracked.join("x")).unwrap();
    let installs = registry.producer("mise.installs").unwrap();
    assert!(matches!(
        bind(installs, &home, false),
        Err(ProducerBindError::Guard(GuardOutcome::Refused { .. }))
    ));
    fs::remove_file(tracked.join("x")).unwrap();
    let bound = bind(installs, &home, false).unwrap();
    assert_eq!(bound.binding.arguments, ["prune", "--tools", "--yes"]);
}

#[test]
fn a_binding_names_the_measured_root_and_admission_makes_it_again() {
    let home = Home::new();
    let registry: ReviewedRules = home.registry();
    let script: PathBuf = write_owner_script(&home.tools, "uv", "exit 0").unwrap();
    let root: PathBuf = home.path.join(".cache/uv");
    fs::create_dir_all(root.join("wheels-v5")).unwrap();
    fs::write(
        root.join("CACHEDIR.TAG"),
        b"Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();
    fs::write(root.join("wheels-v5/pkg"), vec![1_u8; 4096]).unwrap();
    let uv = registry.producer("uv.cache").unwrap();
    let bound = bind(uv, &home, false).unwrap();
    let binding = bound.binding;
    assert_eq!(binding.executable.path.to_path_buf(), script);
    assert_eq!(
        binding.arguments,
        [
            "cache",
            "prune",
            "--no-config",
            "--cache-dir",
            root.to_str().unwrap()
        ]
    );
    assert_eq!(binding.layout, "uv-cache-root");
    assert_eq!(binding.bound, OwnerOperationBound::WithinScope);
    assert!(binding.measured.complete);
    assert!(binding.measured.entries.get() >= 2);
    assert_eq!(binding.working_directory.to_path_buf(), home.path);
    // The check of the coordinator at admission makes the same command
    // from the declaration of the registry.
    assert!(binding_agrees(&binding, uv.operation(), &home.path));
    // The declaration of a released build has other paths, so it does not
    // agree with the binding of the fixture script.
    let released: ReviewedRules = ReviewedRules::new().unwrap();
    assert!(!binding_agrees(
        &binding,
        released.producer("uv.cache").unwrap().operation(),
        &home.path
    ));
}

#[test]
fn a_clear_command_needs_include_clear() {
    let home = Home::new();
    let registry: ReviewedRules = home.registry();
    write_owner_script(&home.tools, "go", "exit 0").unwrap();
    let root: PathBuf = home.path.join("Library/Caches/go-build");
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join("README"),
        b"This directory holds cached build artifacts from the Go build system.\n",
    )
    .unwrap();
    let go = registry.producer("go.build-cache").unwrap();
    assert_eq!(
        bind(go, &home, false),
        Err(ProducerBindError::ClearNotIncluded)
    );
    let bound = bind(go, &home, true).unwrap();
    assert!(bound.binding.clear_opt_in);
    assert_eq!(bound.binding.operation, OwnerOperationKind::Clear);
    assert!(
        bound
            .binding
            .environment
            .iter()
            .any(|entry| entry.name == "GOCACHE" && Path::new(&entry.value) == root)
    );
    assert!(
        bound
            .binding
            .environment
            .iter()
            .any(|entry| entry.name == "GOENV" && entry.value == "off")
    );
}

#[test]
fn a_missing_executable_or_an_absent_root_gives_no_binding() {
    let home = Home::new();
    let registry: ReviewedRules = home.registry();
    let pip = registry.producer("pip.cache").unwrap();
    // The root is absent.
    assert!(matches!(
        bind(pip, &home, true),
        Err(ProducerBindError::NoScope(report)) if report.outcome == RootOutcome::Absent
    ));
    fs::create_dir_all(home.path.join("Library/Caches/pip/http")).unwrap();
    // No executable is at the declared path.
    assert_eq!(
        bind(pip, &home, true),
        Err(ProducerBindError::Bind(OwnerBindError::ExecutableNotFound))
    );
    // A script whose interpreter is not declared is refused.
    let path: PathBuf = home.tools.join("pip3");
    fs::write(&path, "#!/bin/zsh\nexit 0\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        bind(pip, &home, true),
        Err(ProducerBindError::Bind(
            OwnerBindError::InterpreterNotDeclared
        ))
    );
}

#[test]
fn the_inspection_reports_the_executable_the_command_and_the_measurement() {
    let home = Home::new();
    let registry: ReviewedRules = home.registry();
    let script: PathBuf = write_owner_script(&home.tools, "pnpm", "exit 0").unwrap();
    let store: PathBuf = home.path.join("Library/pnpm/store");
    fs::create_dir_all(store.join("v10/files")).unwrap();
    fs::write(store.join("v10/files/a"), vec![2_u8; 8192]).unwrap();
    let pnpm = registry.producer("pnpm.content-store").unwrap();
    let inspection = pnpm.inspect(
        &home.host(),
        1 << 20,
        &CancellationToken::new(),
        &WallScanClock,
    );
    assert_eq!(inspection.program.executable.unwrap().to_path_buf(), script);
    assert!(inspection.program.interpreter.is_some());
    assert_eq!(inspection.scope.outcome, RootOutcome::Examined);
    assert_eq!(
        inspection.arguments,
        ["store", "prune", "--store-dir", store.to_str().unwrap()]
    );
    assert!(inspection.whole_cache);
    assert!(!inspection.needs_include_clear);
    assert!(inspection.measured.unwrap().complete);
    // A rule whose root is absent has the text of the parameter.
    let mise = registry.producer("mise.cache").unwrap().inspect(
        &home.host(),
        1 << 20,
        &CancellationToken::new(),
        &WallScanClock,
    );
    assert_eq!(mise.scope.outcome, RootOutcome::Absent);
    assert_eq!(mise.program.problem, Some("executable_not_found"));
    assert!(mise.measured.is_none());
    assert!(
        mise.environment
            .iter()
            .any(|entry| entry.name == "MISE_CACHE_DIR")
    );
}

#[test]
fn each_spec_names_the_scope_root_to_its_producer() {
    // The producer acts on the measured root only when the command names
    // it: in an argument or in the environment.
    for spec in PRODUCER_SPECS {
        let in_arguments: bool = spec.arguments.contains(&Part::ScopeRoot);
        let in_environment: bool = spec
            .environment
            .iter()
            .any(|(_, value)| *value == Part::ScopeRoot);
        // `simctl delete unavailable` acts on the default device set of
        // the user, which `simctl` uses with no option.
        assert!(
            in_arguments
                || in_environment
                || spec.id == "simulator.devices"
                || spec.selection.is_some()
                || spec
                    .estimate
                    .is_some_and(svalnir_core::action::ToolEstimateSource::is_report),
            "{}",
            spec.id
        );
    }
}

#[test]
fn the_owner_of_a_home_is_the_principal_of_the_fixture() {
    let home = Home::new();
    assert_eq!(
        fs::metadata(&home.path).unwrap().uid(),
        home.principal.get()
    );
}

#[test]
fn a_root_with_a_typing_error_is_never_a_scope() {
    // A configuration value names a directory of the user: the producer
    // command would empty it. With no marker of uv, no plan binds it.
    let home = Home::new();
    let registry: ReviewedRules = home.registry();
    write_owner_script(&home.tools, "uv", "exit 0").unwrap();
    home.write(".config/uv/uv.toml", b"cache-dir = \"~/code\"\n");
    let work: PathBuf = home.write("code/app/main.rs", b"fn main() {}\n");
    let uv = registry.producer("uv.cache").unwrap();
    assert!(matches!(
        bind(uv, &home, false),
        Err(ProducerBindError::NoScope(report))
            if report.outcome == RootOutcome::Refused(OWNER_SCOPE_UNMARKED)
    ));
    // The same for each other rule whose root is a plain directory.
    let go = registry.producer("go.module-cache").unwrap();
    fs::create_dir_all(home.path.join("go/pkg/mod/github.com")).unwrap();
    write_owner_script(&home.tools, "go", "exit 0").unwrap();
    assert!(matches!(
        bind(go, &home, true),
        Err(ProducerBindError::NoScope(report))
            if report.outcome == RootOutcome::Refused(OWNER_SCOPE_UNMARKED)
    ));
    assert!(work.exists());
    // The rule `mise.cache` needs the `.auto_prune` of mise in its root.
    fs::create_dir_all(home.path.join("Library/Caches/mise/node")).unwrap();
    let mise = registry.producer("mise.cache").unwrap();
    assert_eq!(
        mise.scope(&home.host()).outcome,
        RootOutcome::Refused(OWNER_SCOPE_UNMARKED)
    );
    // The directory form, as one host has it.
    fs::create_dir(home.path.join("Library/Caches/mise/.auto_prune")).unwrap();
    assert_eq!(mise.scope(&home.host()).outcome, RootOutcome::Examined);
    // The file form.
    fs::remove_dir(home.path.join("Library/Caches/mise/.auto_prune")).unwrap();
    home.write("Library/Caches/mise/.auto_prune", b"");
    assert_eq!(mise.scope(&home.host()).outcome, RootOutcome::Examined);
    // A symbolic link of that name is no marker.
    fs::remove_file(home.path.join("Library/Caches/mise/.auto_prune")).unwrap();
    symlink(
        &home.path,
        home.path.join("Library/Caches/mise/.auto_prune"),
    )
    .unwrap();
    assert_eq!(
        mise.scope(&home.host()).outcome,
        RootOutcome::Refused(OWNER_SCOPE_UNMARKED)
    );
}

/// A Mach-O executable that the checks of the owner executor accept.
fn native_program(home: &Home, relative: &str) -> PathBuf {
    let path: PathBuf = home.path.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::copy("/bin/sh", &path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[test]
fn the_latest_installs_of_mise_are_executable_locations() {
    let home = Home::new();
    let registry: ReviewedRules = ReviewedRules::new().unwrap();
    let installs: PathBuf = home.path.join(".local/share/mise/installs");
    let link = |tool: &str| {
        symlink("1.0.0", installs.join(tool).join("latest")).unwrap();
    };
    // `npm` of the `latest` node: the script `npm-cli.js` with the `node`
    // of the same install as its interpreter.
    let node: PathBuf = native_program(&home, ".local/share/mise/installs/node/1.0.0/bin/node");
    let npm: PathBuf = home.write(
        ".local/share/mise/installs/node/1.0.0/lib/node_modules/npm/bin/npm-cli.js",
        b"#!/usr/bin/env node\nrequire('../lib/cli.js')\n",
    );
    fs::set_permissions(&npm, fs::Permissions::from_mode(0o755)).unwrap();
    link("node");
    let operation = registry.producer("npm.content-cache").unwrap().operation();
    // The host can have its own Node.js, which comes first in the sequence,
    // so the test reads the declared locations and binds the files directly.
    let located = canonical_locations(&operation.executables, &home.path);
    assert!(located.contains(&fs::canonicalize(&npm).unwrap()));
    let interpreters = canonical_interpreters(&operation.interpreters, &home.path);
    assert!(interpreters.contains(&(fs::canonicalize(&node).unwrap(), Vec::new())));
    // Another `node` comes first in the declared sequence, as the `node` of
    // Homebrew does: the script runs with the `node` of its own install.
    let other: PathBuf = native_program(&home, "other/bin/node");
    let mut declared = vec![(fs::canonicalize(&other).unwrap(), Vec::new())];
    declared.extend(interpreters.iter().cloned());
    let (executable, interpreter) = examine_program(
        &fs::canonicalize(&npm).unwrap(),
        &declared,
        home.principal,
        1 << 28,
    )
    .unwrap();
    assert_eq!(
        executable.path.to_path_buf(),
        fs::canonicalize(&npm).unwrap()
    );
    assert_eq!(
        interpreter.unwrap().executable.path.to_path_buf(),
        fs::canonicalize(&node).unwrap()
    );
    // With the real declared sequence, the binding is the same.
    let (_, interpreter) = examine_program(
        &fs::canonicalize(&npm).unwrap(),
        &interpreters,
        home.principal,
        1 << 28,
    )
    .unwrap();
    assert_eq!(
        interpreter.unwrap().executable.path.to_path_buf(),
        fs::canonicalize(&node).unwrap()
    );
    // The Bash wrapper `bin/npm` of that install is not a location.
    let wrapper: PathBuf = home.write(
        ".local/share/mise/installs/node/1.0.0/bin/npm",
        b"#!/usr/bin/env bash\nexit 0\n",
    );
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
    for spec in PRODUCER_SPECS {
        for location in spec.executables {
            assert!(
                !matches!(location, crate::rules::caches::Location::Home(path) if path.ends_with("latest/bin/npm")
                    || path.ends_with("latest/bin/pip3")),
                "{}",
                spec.id
            );
        }
    }
    // `uv` of the `latest` install of mise is in the directory of its
    // archive.
    let uv: PathBuf = native_program(
        &home,
        ".local/share/mise/installs/uv/1.0.0/uv-aarch64-apple-darwin/uv",
    );
    link("uv");
    let operation = registry.producer("uv.cache").unwrap().operation();
    let located = canonical_locations(&operation.executables, &home.path);
    assert!(located.contains(&fs::canonicalize(&uv).unwrap()));
    let (_, interpreter) = examine_program(
        &fs::canonicalize(&uv).unwrap(),
        &[],
        home.principal,
        1 << 28,
    )
    .unwrap();
    assert!(interpreter.is_none());
}

#[test]
fn the_checks_at_admission_read_the_marker_and_the_guards_again() {
    let home = Home::new();
    let registry: ReviewedRules = home.registry();
    let root: PathBuf = home.path.join(".cache/uv");
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join("CACHEDIR.TAG"),
        b"Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();
    let rule = registry
        .producer("uv.cache")
        .unwrap()
        .rule()
        .reference
        .clone();
    assert_eq!(
        scope_evidence(
            (&rule, OwnerOperationKind::Prune),
            &root,
            (&home.path, &home.locations),
            home.principal,
            &BindingFacts::new(home.principal, None),
        ),
        Ok(())
    );
    fs::remove_file(root.join("CACHEDIR.TAG")).unwrap();
    assert_eq!(
        scope_evidence(
            (&rule, OwnerOperationKind::Prune),
            &root,
            (&home.path, &home.locations),
            home.principal,
            &BindingFacts::new(home.principal, None),
        ),
        Err(OWNER_SCOPE_UNMARKED)
    );
    // A rule that is not of this module, as the fixture rule, passes.
    let other = registry
        .cache("cocoapods.cache")
        .unwrap()
        .rule()
        .reference
        .clone();
    assert_eq!(
        scope_evidence(
            (&other, OwnerOperationKind::Prune),
            &root,
            (&home.path, &home.locations),
            home.principal,
            &BindingFacts::new(home.principal, None),
        ),
        Ok(())
    );
}

#[test]
fn the_module_cache_is_below_the_first_path_of_gopath() {
    let home = Home::new();
    let registry: ReviewedRules = ReviewedRules::new().unwrap();
    let go = registry.producer("go.module-cache").unwrap();
    assert_eq!(
        go.scope(&home.host()).path,
        Some(home.path.join("go/pkg/mod"))
    );
    let first: PathBuf = home.path.join("work/gopath");
    let text: String = format!(
        "GOPATH={}:{}\n",
        first.display(),
        home.path.join("other").display()
    );
    home.write("Library/Application Support/go/env", text.as_bytes());
    let report = go.scope(&home.host());
    assert_eq!(report.path, Some(first.join("pkg/mod")));
    assert!(matches!(
        report.resolution,
        RootResolution::Configured { .. }
    ));
    // `GOMODCACHE` takes priority over `GOPATH`.
    let named: PathBuf = home.path.join("mods");
    home.write(
        "Library/Application Support/go/env",
        format!("{text}GOMODCACHE={}\n", named.display()).as_bytes(),
    );
    assert_eq!(go.scope(&home.host()).path, Some(named));
}

#[test]
fn a_system_brew_env_that_changes_the_effect_refuses_homebrew() {
    let home = Home::new();
    let absent: PathBuf = home.path.join("etc/absent/brew.env");
    assert_eq!(
        homebrew_system_env(std::slice::from_ref(&absent)),
        GuardOutcome::Passed { files: 0 }
    );
    let quiet: PathBuf = home.write("etc/quiet/brew.env", b"HOMEBREW_NO_EMOJI=1\n");
    assert_eq!(
        homebrew_system_env(&[absent.clone(), quiet.clone()]),
        GuardOutcome::Passed { files: 1 }
    );
    for line in [
        "HOMEBREW_CACHE=/tmp/elsewhere",
        "HOMEBREW_SYSTEM_ENV_TAKES_PRIORITY=1",
        "HOMEBREW_NO_INSTALL_CLEANUP=",
        "HOMEBREW_AUTOREMOVE=1",
    ] {
        let file: PathBuf = home.write("etc/loud/brew.env", format!("{line}\n").as_bytes());
        assert_eq!(
            homebrew_system_env(&[quiet.clone(), file.clone()]),
            GuardOutcome::Refused {
                reason: HOMEBREW_ENV_OVERRIDES,
                path: file,
            },
            "{line}"
        );
    }
    // The declaration has the fixed value that stops the autoremove.
    let registry: ReviewedRules = ReviewedRules::new().unwrap();
    let brew = registry.producer("homebrew.cleanup").unwrap().operation();
    assert!(
        brew.environment
            .iter()
            .any(|entry| entry.name == "HOMEBREW_NO_AUTOREMOVE")
    );
}

fn entry(rule: &str, path: PathBuf) -> CacheLocationEntry {
    CacheLocationEntry {
        rule: rule.to_owned(),
        path,
    }
}

#[test]
fn a_configured_location_is_the_scope_root_of_an_owner_rule() {
    let home = Home::new();
    let registry: ReviewedRules = home.registry();
    write_owner_script(&home.tools, "uv", "exit 0").unwrap();
    let uv = registry.producer("uv.cache").unwrap();
    // The default root exists and has its marker, and a configured location
    // takes its place as the scope root.
    let default: PathBuf = home.path.join(".cache/uv");
    fs::create_dir_all(&default).unwrap();
    let tag: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55\n";
    fs::write(default.join("CACHEDIR.TAG"), tag).unwrap();
    let configured: PathBuf = home.path.join("caches/uv");
    let entries = [entry("uv.cache", configured.clone())];
    // No marker: the existing code.
    fs::create_dir_all(&configured).unwrap();
    let report = uv.scope(&home.host_with(&entries));
    assert_eq!(report.resolution, RootResolution::ConfiguredLocation);
    assert_eq!(report.path, Some(configured.clone()));
    assert_eq!(report.outcome, RootOutcome::Refused(OWNER_SCOPE_UNMARKED));
    // With the marker, and the command names the configured root.
    fs::write(configured.join("CACHEDIR.TAG"), tag).unwrap();
    let request = ProducerBindRequest {
        host: home.host_with(&entries),
        include_clear: false,
        max_executable_bytes: 1 << 20,
        scope_limits: ScopeLimits::default(),
        selected: None,
        estimate_tool: None,
    };
    let bound = uv
        .bind(&request, &CancellationToken::new(), &WallScanClock)
        .unwrap();
    assert_eq!(bound.scope.outcome, RootOutcome::Examined);
    assert_eq!(
        bound.binding.arguments.last().unwrap(),
        configured.to_str().unwrap()
    );
    // The inspection shows the source.
    let inspection = uv.inspect(
        &home.host_with(&entries),
        1 << 20,
        &CancellationToken::new(),
        &WallScanClock,
    );
    assert_eq!(
        inspection.scope.resolution,
        RootResolution::ConfiguredLocation
    );
    // Without the entry the root is the default again.
    assert_eq!(uv.scope(&home.host()).path, Some(default));
}

#[test]
fn a_configured_location_of_an_owner_rule_has_each_check_of_a_root() {
    let home = Home::new();
    let registry: ReviewedRules = ReviewedRules::new().unwrap();
    let mise = registry.producer("mise.cache").unwrap();
    let scope = |path: &Path| {
        let entries = [entry("mise.cache", path.to_path_buf())];
        mise.scope(&home.host_with(&entries))
    };
    // A symbolic link.
    fs::create_dir_all(home.path.join("real/.auto_prune")).unwrap();
    symlink(home.path.join("real"), home.path.join("linked")).unwrap();
    assert_eq!(
        scope(&home.path.join("linked")).outcome,
        RootOutcome::Refused("root_not_directory")
    );
    // A Git work tree.
    fs::create_dir_all(home.path.join("work/app/cache/.auto_prune")).unwrap();
    fs::create_dir(home.path.join("work/app/.git")).unwrap();
    assert_eq!(
        scope(&home.path.join("work/app/cache")).outcome,
        RootOutcome::Refused("configuration_in_work_tree")
    );
    // A project folder with no Git.
    fs::create_dir_all(home.path.join("proj/cache/.auto_prune")).unwrap();
    fs::write(home.path.join("proj/package.json"), b"{}").unwrap();
    assert_eq!(
        scope(&home.path.join("proj/cache")).outcome,
        RootOutcome::Refused("root_in_project")
    );
    // A location outside the home directory under a directory that the
    // group can write.
    let outside: TempDir = TempDir::new().unwrap();
    let base: PathBuf = fs::canonicalize(outside.path()).unwrap();
    fs::create_dir_all(base.join("shared/cache/.auto_prune")).unwrap();
    fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(base.join("shared"), fs::Permissions::from_mode(0o775)).unwrap();
    assert_eq!(
        scope(&base.join("shared/cache")).outcome,
        RootOutcome::Refused("root_ancestor_writable")
    );
    fs::set_permissions(base.join("shared"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        scope(&base.join("shared/cache")).outcome,
        RootOutcome::Examined
    );
    // The home directory.
    assert!(matches!(
        scope(&home.path).outcome,
        RootOutcome::Refused("root_protected" | "root_contains_home")
    ));
    // A root that is absent is no error.
    assert_eq!(
        scope(&home.path.join("absent")).outcome,
        RootOutcome::Absent
    );
}

#[test]
fn a_configured_installs_directory_of_mise_is_the_scope_root_with_its_marker() {
    let home = Home::new();
    let registry: ReviewedRules = ReviewedRules::new().unwrap();
    let installs = registry.producer("mise.installs").unwrap();
    let location: PathBuf = home.path.join("tools/mise-installs");
    fs::create_dir_all(location.join("node/22")).unwrap();
    let entries = [entry("mise.installs", location.clone())];
    let report = installs.scope(&home.host_with(&entries));
    assert_eq!(report.resolution, RootResolution::ConfiguredLocation);
    assert_eq!(report.path, Some(location.clone()));
    assert_eq!(report.outcome, RootOutcome::Refused("owner_scope_unmarked"));
    fs::write(location.join(".mise-installs.toml"), b"").unwrap();
    assert_eq!(
        installs.scope(&home.host_with(&entries)).outcome,
        RootOutcome::Examined
    );
    let command = installs
        .spec()
        .environment
        .iter()
        .find(|(name, _)| *name == "MISE_INSTALLS_DIR");
    assert_eq!(command, Some(&("MISE_INSTALLS_DIR", Part::ScopeRoot)));
}

#[test]
fn a_user_brew_env_that_changes_the_effect_refuses_homebrew() {
    let home = Home::new();
    let file: PathBuf = home.path.join(".homebrew/brew.env");
    assert_eq!(
        homebrew_user_env(&home.path),
        GuardOutcome::Passed { files: 0 }
    );
    home.write(".homebrew/brew.env", b"HOMEBREW_NO_EMOJI=1\n");
    assert_eq!(
        homebrew_user_env(&home.path),
        GuardOutcome::Passed { files: 1 }
    );
    // The root of the rule is read from this file, so the cache is no
    // difference.
    home.write(".homebrew/brew.env", b"HOMEBREW_CACHE=/tmp/elsewhere\n");
    assert_eq!(
        homebrew_user_env(&home.path),
        GuardOutcome::Passed { files: 1 }
    );
    for line in [
        "HOMEBREW_NO_INSTALL_CLEANUP=",
        "HOMEBREW_AUTOREMOVE=1",
        "HOMEBREW_CLEANUP_MAX_AGE_DAYS=1",
        "HOMEBREW_NO_AUTO_UPDATE=",
    ] {
        home.write(".homebrew/brew.env", format!("{line}\n").as_bytes());
        assert_eq!(
            homebrew_user_env(&home.path),
            GuardOutcome::Refused {
                reason: HOMEBREW_ENV_OVERRIDES,
                path: file.clone(),
            },
            "{line}"
        );
    }
    // A link is not followed, and the file is refused.
    fs::remove_file(&file).unwrap();
    let target: PathBuf = home.write("other/brew.env", b"HOMEBREW_NO_EMOJI=1\n");
    symlink(&target, &file).unwrap();
    assert!(matches!(
        homebrew_user_env(&home.path),
        GuardOutcome::Refused { .. }
    ));
    // A file that is too large is refused.
    fs::remove_file(&file).unwrap();
    home.write(".homebrew/brew.env", &vec![b'#'; 70 * 1024]);
    assert!(matches!(
        homebrew_user_env(&home.path),
        GuardOutcome::Refused { .. }
    ));
}

#[test]
fn the_checks_at_admission_read_the_location_again() {
    let home = Home::new();
    let registry: ReviewedRules = ReviewedRules::new().unwrap();
    let rule = registry
        .producer("mise.cache")
        .unwrap()
        .rule()
        .reference
        .clone();
    let root: PathBuf = home.path.join("work/cache");
    fs::create_dir_all(root.join(".auto_prune")).unwrap();
    let check = || {
        scope_evidence(
            (&rule, OwnerOperationKind::Prune),
            &root,
            (&home.path, &home.locations),
            home.principal,
            &BindingFacts::new(home.principal, None),
        )
    };
    assert_eq!(check(), Ok(()));
    // A project marker that appears between the plan and the step.
    fs::write(home.path.join("work/Package.swift"), b"").unwrap();
    assert_eq!(check(), Err("root_in_project"));
    fs::remove_file(home.path.join("work/Package.swift")).unwrap();
    assert_eq!(check(), Ok(()));
    // A Git directory that appears between the plan and the step.
    fs::create_dir(home.path.join("work/.git")).unwrap();
    assert_eq!(check(), Err("configuration_in_work_tree"));
}

// ---------------------------------------------------------------------
// `simulator.devices` (backlog task `RULE-11`)
// ---------------------------------------------------------------------

const DEVICE: &str = "6D2C1E9A-0B3F-4D4E-9A51-2C7B8E3F1A20";

/// A device set with the marker `device_set.plist` and one device in the
/// state `state`, and the fake `xcrun` of the tools directory.
fn device_set(home: &Home, state: i64) -> PathBuf {
    write_owner_script(&home.tools, "xcrun", "exit 0").unwrap();
    let set: PathBuf = home.path.join("Library/Developer/CoreSimulator/Devices");
    fs::create_dir_all(set.join(DEVICE).join("data")).unwrap();
    fs::write(set.join("device_set.plist"), b"<plist/>").unwrap();
    write_device(&set.join(DEVICE), state);
    set
}

fn write_device(device: &Path, state: i64) {
    let udid: &str = device.file_name().unwrap().to_str().unwrap();
    fs::write(
        device.join("device.plist"),
        crate::rules::owner_tools::tests::device_plist(udid, state),
    )
    .unwrap();
}

fn bind_device(
    rule: &ProducerRule,
    home: &Home,
    include_clear: bool,
    device: &str,
) -> Result<super::ProducerBinding, ProducerBindError> {
    let request = ProducerBindRequest {
        selected: Some(device),
        estimate_tool: None,
        ..home.request(include_clear)
    };
    rule.bind(&request, &CancellationToken::new(), &WallScanClock)
}

#[test]
fn the_simulator_rule_has_two_commands_on_two_scopes() {
    let registry: ReviewedRules = ReviewedRules::new().unwrap();
    let simulator = registry.producer("simulator.devices").unwrap();
    assert_eq!(
        simulator.rule().reference.revision.as_str(),
        EXTENDED_RULE_REVISION
    );
    let operation = simulator.operation();
    let prune = operation.command(OwnerOperationKind::Prune).unwrap();
    assert_eq!(
        prune.arguments,
        [
            ParameterPart::Literal("simctl".to_owned()),
            ParameterPart::Literal("delete".to_owned()),
            ParameterPart::Literal("unavailable".to_owned()),
        ]
    );
    let clear = operation.command(OwnerOperationKind::Clear).unwrap();
    assert_eq!(clear.arguments[2], ParameterPart::ScopeRootName);
    assert_eq!(clear.bound, OwnerOperationBound::Unbounded);
    assert_eq!(prune.bound, OwnerOperationBound::Unbounded);
    // The executable is the one fixed system path.
    assert_eq!(operation.executables.len(), 1);
    assert_eq!(
        operation.executables[0].path.as_utf8(),
        Some("/usr/bin/xcrun")
    );
    // The registry has one revision of the identity, also for the
    // inspection of the owner tools.
    assert_eq!(
        registry.owner_tools().simulator().reference,
        simulator.rule().reference
    );
}

#[test]
fn the_prune_binds_the_marked_device_set() {
    let home = Home::new();
    let registry: ReviewedRules = home.registry();
    let set: PathBuf = device_set(&home, 1);
    let simulator = registry.producer("simulator.devices").unwrap();
    let bound = bind(simulator, &home, false).unwrap();
    assert_eq!(bound.binding.operation, OwnerOperationKind::Prune);
    assert_eq!(bound.binding.root_path.to_path_buf(), set);
    assert_eq!(bound.binding.arguments, ["simctl", "delete", "unavailable"]);
    assert_eq!(bound.binding.layout, "coresimulator-device-set");
    assert!(binding_agrees(
        &bound.binding,
        simulator.operation(),
        &home.path
    ));
    // With no marker, no scope.
    fs::remove_file(set.join("device_set.plist")).unwrap();
    assert!(matches!(
        bind(simulator, &home, false),
        Err(ProducerBindError::NoScope(_))
    ));
}

#[test]
fn the_deletion_of_one_device_binds_its_directory_and_admission_makes_it_again() {
    let home = Home::new();
    let registry: ReviewedRules = home.registry();
    let set: PathBuf = device_set(&home, 1);
    let simulator = registry.producer("simulator.devices").unwrap();
    // The kind `clear` needs the consent.
    assert_eq!(
        bind_device(simulator, &home, false, DEVICE),
        Err(ProducerBindError::ClearNotIncluded)
    );
    let bound = bind_device(simulator, &home, true, DEVICE).unwrap();
    let binding = bound.binding;
    assert_eq!(binding.operation, OwnerOperationKind::Clear);
    assert!(binding.clear_opt_in);
    assert_eq!(binding.root_path.to_path_buf(), set.join(DEVICE));
    assert_eq!(binding.arguments, ["simctl", "delete", DEVICE]);
    assert_eq!(binding.layout, "coresimulator-device");
    assert!(binding.measured.complete);
    // Admission makes the same command from the declaration and the
    // scope root of the plan.
    assert!(binding_agrees(&binding, simulator.operation(), &home.path));
    // A plan whose argument names another device than its scope root does
    // not agree.
    let mut other = binding.clone();
    other.arguments[2] = "0A1B2C3D-0B3F-4D4E-9A51-2C7B8E3F1A20".to_owned();
    assert!(!binding_agrees(&other, simulator.operation(), &home.path));
    // The checks at admission and before the step pass for a device that
    // is shut down.
    let rule = simulator.rule().reference.clone();
    let check = || {
        scope_evidence(
            (&rule, OwnerOperationKind::Clear),
            &set.join(DEVICE),
            (&home.path, &home.locations),
            home.principal,
            &BindingFacts::new(home.principal, None),
        )
    };
    assert_eq!(check(), Ok(()));
    // A device that booted after the plan is refused at admission and
    // before the step.
    write_device(&set.join(DEVICE), 3);
    assert_eq!(check(), Err(super::DEVICE_NOT_SHUT_DOWN));
    // A device set that lost its marker refuses the step too.
    write_device(&set.join(DEVICE), 1);
    fs::remove_file(set.join("device_set.plist")).unwrap();
    assert_eq!(check(), Err(OWNER_SCOPE_UNMARKED));
    fs::write(set.join("device_set.plist"), b"<plist/>").unwrap();
    // A plan of a copy of the device set at another place is refused: the
    // command acts on the default device set, not on the copy.
    let copy: PathBuf = home.path.join("copy/Devices");
    fs::create_dir_all(copy.join(DEVICE)).unwrap();
    fs::write(copy.join("device_set.plist"), b"<plist/>").unwrap();
    write_device(&copy.join(DEVICE), 1);
    for (kind, root) in [
        (OwnerOperationKind::Clear, copy.join(DEVICE)),
        (OwnerOperationKind::Prune, copy.clone()),
    ] {
        assert_eq!(
            scope_evidence(
                (&rule, kind),
                &root,
                (&home.path, &home.locations),
                home.principal,
                &BindingFacts::new(home.principal, None),
            ),
            Err(super::OWNER_SCOPE_NOT_FIXED_ROOT),
            "{kind:?}"
        );
    }
    // The default device set itself passes for the prune.
    assert_eq!(
        scope_evidence(
            (&rule, OwnerOperationKind::Prune),
            &set,
            (&home.path, &home.locations),
            home.principal,
            &BindingFacts::new(home.principal, None),
        ),
        Ok(())
    );
}

#[test]
fn a_booted_or_unreadable_device_and_a_bad_identity_give_no_binding() {
    let home = Home::new();
    let registry: ReviewedRules = home.registry();
    let set: PathBuf = device_set(&home, 3);
    let simulator = registry.producer("simulator.devices").unwrap();
    // A booted device.
    assert!(matches!(
        bind_device(simulator, &home, true, DEVICE),
        Err(ProducerBindError::Guard(GuardOutcome::Refused {
            reason: super::DEVICE_NOT_SHUT_DOWN,
            ..
        }))
    ));
    // A `device.plist` that names another device.
    fs::write(
        set.join(DEVICE).join("device.plist"),
        crate::rules::owner_tools::tests::device_plist("0A1B2C3D-0B3F-4D4E-9A51-2C7B8E3F1A20", 1),
    )
    .unwrap();
    assert!(matches!(
        bind_device(simulator, &home, true, DEVICE),
        Err(ProducerBindError::Guard(GuardOutcome::Refused {
            reason: "device_plist_not_valid",
            ..
        }))
    ));
    // A name that is not a device identity: lower case, a path, and the
    // parent directory.
    for name in [
        "6d2c1e9a-0b3f-4d4e-9a51-2c7b8e3f1a20",
        "../Devices",
        "6D2C1E9A-0B3F-4D4E-9A51-2C7B8E3F1A2",
        "",
    ] {
        assert_eq!(
            bind_device(simulator, &home, true, name),
            Err(ProducerBindError::SelectionNotValid),
            "{name}"
        );
    }
    // A rule with no selected command refuses a selection.
    write_owner_script(&home.tools, "go", "exit 0").unwrap();
    let go = registry.producer("go.build-cache").unwrap();
    assert_eq!(
        bind_device(go, &home, true, DEVICE),
        Err(ProducerBindError::SelectionNotValid)
    );
}

#[test]
fn a_device_directory_that_is_a_symbolic_link_is_not_a_scope() {
    let home = Home::new();
    let registry: ReviewedRules = home.registry();
    let set: PathBuf = device_set(&home, 1);
    let real: PathBuf = home.path.join("elsewhere");
    fs::rename(set.join(DEVICE), &real).unwrap();
    symlink(&real, set.join(DEVICE)).unwrap();
    let simulator = registry.producer("simulator.devices").unwrap();
    assert!(matches!(
        bind_device(simulator, &home, true, DEVICE),
        Err(ProducerBindError::NoScope(_))
    ));
}

#[test]
fn the_ccache_rule_clears_the_marked_cache_named_in_its_environment() {
    let home = Home::new();
    let registry: ReviewedRules = home.registry();
    let script: PathBuf = write_owner_script(&home.tools, "ccache", "exit 0").unwrap();
    let ccache = registry.producer("ccache.cache").unwrap();
    let root: PathBuf = home.path.join("Library/Caches/ccache");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("ccache.conf"), b"max_size = 5G\n").unwrap();
    assert_eq!(
        ccache.scope(&home.host()).outcome,
        RootOutcome::Refused(OWNER_SCOPE_UNMARKED)
    );
    fs::create_dir_all(root.join("a/3")).unwrap();
    fs::write(root.join("a/3/entryR"), vec![1_u8; 4096]).unwrap();
    assert_eq!(ccache.scope(&home.host()).outcome, RootOutcome::Examined);
    assert_eq!(
        bind(ccache, &home, false),
        Err(ProducerBindError::ClearNotIncluded)
    );
    let binding = bind(ccache, &home, true).unwrap().binding;
    assert_eq!(binding.executable.path.to_path_buf(), script);
    assert_eq!(binding.arguments, ["--clear"]);
    assert_eq!(binding.operation, OwnerOperationKind::Clear);
    assert_eq!(binding.bound, OwnerOperationBound::Unbounded);
    assert!(
        binding
            .environment
            .iter()
            .any(|entry| entry.name == "CCACHE_DIR" && Path::new(&entry.value) == root)
    );
    assert!(binding_agrees(&binding, ccache.operation(), &home.path));
    assert_eq!(
        ccache.spec().location,
        crate::rules::caches::LocationForm::NotAccepted
    );
}

#[test]
fn the_conda_rule_takes_its_root_from_condarc_or_a_location_and_has_no_default() {
    let home = Home::new();
    let registry: ReviewedRules = home.registry();
    let script: PathBuf = write_owner_script(&home.tools, "conda", "exit 0").unwrap();
    let conda = registry.producer("conda.packages").unwrap();
    fs::create_dir_all(home.path.join(".conda/pkgs")).unwrap();
    fs::write(home.path.join(".conda/pkgs/urls.txt"), b"").unwrap();
    let report = conda.scope(&home.host());
    assert_eq!(report.path, None);
    assert_eq!(report.outcome, RootOutcome::NoPath);
    let root: PathBuf = home.path.join("conda-pkgs");
    fs::create_dir_all(&root).unwrap();
    home.write(
        ".condarc",
        b"channels:\n  - conda-forge\npkgs_dirs:\n  - ~/conda-pkgs # first\n  - /opt/other\n",
    );
    assert_eq!(
        conda.scope(&home.host()).outcome,
        RootOutcome::Refused(OWNER_SCOPE_UNMARKED)
    );
    fs::write(
        root.join("urls.txt"),
        b"https://conda.anaconda.org/x.conda\n",
    )
    .unwrap();
    let report = conda.scope(&home.host());
    assert_eq!(report.path.as_deref(), Some(root.as_path()));
    assert_eq!(report.outcome, RootOutcome::Examined);
    let binding = bind(conda, &home, false).unwrap().binding;
    assert_eq!(binding.executable.path.to_path_buf(), script);
    assert_eq!(
        binding.arguments,
        ["clean", "--packages", "--tarballs", "--yes"]
    );
    assert_eq!(binding.operation, OwnerOperationKind::Prune);
    assert_eq!(binding.bound, OwnerOperationBound::Unbounded);
    assert!(
        binding
            .environment
            .iter()
            .any(|entry| entry.name == "CONDA_PKGS_DIRS" && Path::new(&entry.value) == root)
    );
    assert!(binding_agrees(&binding, conda.operation(), &home.path));
    home.write(".condarc", b"pkgs_dirs: ~/conda-pkgs\n");
    assert_eq!(conda.scope(&home.host()).path, None);
    let located: PathBuf = home.path.join("Located");
    fs::create_dir_all(&located).unwrap();
    fs::write(located.join("urls.txt"), b"").unwrap();
    home.write(".condarc", b"pkgs_dirs: []\n");
    let entries = [entry("conda.packages", located.clone())];
    let report = conda.scope(&home.host_with(&entries));
    assert_eq!(report.path.as_deref(), Some(located.as_path()));
    assert_eq!(report.outcome, RootOutcome::Examined);
}

const IMAGE: &str = "0F3A7C22-6B1D-4E55-8A90-123456789ABC";
const SECOND_IMAGE: &str = "AAAAAAAA-6B1D-4E55-8A90-123456789ABC";
const RUNTIME_ID: &str = "com.apple.CoreSimulator.SimRuntime.iOS-27-1";
const OTHER_RUNTIME_ID: &str = "com.apple.CoreSimulator.SimRuntime.watchOS-27-0";

fn runtime_root(home: &Home, images: &[(&str, &str)]) -> PathBuf {
    write_owner_script(&home.tools, "xcrun", "exit 0").unwrap();
    let root: PathBuf = home.path.join("system/CoreSimulator");
    fs::create_dir_all(root.join("Images")).unwrap();
    fs::write(
        root.join("Images/images.plist"),
        crate::rules::owner_tools::tests::images_plist(images),
    )
    .unwrap();
    root
}

fn runtime_device(home: &Home, runtime: &str) {
    let device: PathBuf = home
        .path
        .join("Library/Developer/CoreSimulator/Devices")
        .join(DEVICE);
    fs::create_dir_all(&device).unwrap();
    fs::write(
        device.join("device.plist"),
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict><key>UDID</key><string>{DEVICE}</string><key>runtime</key><string>{runtime}</string><key>state</key><integer>1</integer></dict></plist>\n"
        ),
    )
    .unwrap();
}

fn estimate_tool(home: &Home, body: &str) -> crate::rules::owner_tools::engine::EngineTool {
    let script: PathBuf = write_owner_script(&home.tools, "simctl-list", body).unwrap();
    crate::rules::owner_tools::engine::EngineTool {
        executables: vec![script],
        interpreters: vec![(PathBuf::from("/bin/sh"), Vec::new())],
        deadline: std::time::Duration::from_secs(5),
    }
}

fn bind_runtime(
    home: &Home,
    root: &Path,
    uuid: Option<&str>,
    tool: &crate::rules::owner_tools::engine::EngineTool,
) -> Result<super::ProducerBinding, ProducerBindError> {
    let registry = home.registry();
    let rule = registry
        .producer("simulator.runtimes")
        .unwrap()
        .with_fixture_system_root(root);
    let request = ProducerBindRequest {
        selected: uuid,
        estimate_tool: Some(tool),
        ..home.request(true)
    };
    rule.bind(&request, &CancellationToken::new(), &WallScanClock)
}

const LIST_BODY: &str = "echo '{\"0F3A7C22-6B1D-4E55-8A90-123456789ABC\":{\"sizeBytes\":123456}}'";

#[test]
fn a_runtime_that_no_device_names_binds_with_its_selection_and_the_reported_size() {
    let home = Home::new();
    let root = runtime_root(
        &home,
        &[(IMAGE, RUNTIME_ID), (SECOND_IMAGE, OTHER_RUNTIME_ID)],
    );
    runtime_device(
        &home,
        OTHER_RUNTIME_ID
            .replace("watchOS-27-0", "tvOS-27-0")
            .as_str(),
    );
    let tool = estimate_tool(&home, LIST_BODY);
    let bound = bind_runtime(&home, &root, Some(IMAGE), &tool).unwrap();
    let binding = bound.binding;
    assert_eq!(binding.selection.as_deref(), Some(IMAGE));
    assert_eq!(binding.root_owner, home.principal);
    assert_eq!(binding.layout, "coresimulator-runtime-images");
    assert_eq!(&binding.arguments[..3], ["simctl", "runtime", "delete"]);
    assert_eq!(binding.arguments[3], IMAGE);
    let estimate = binding.tool_estimate.unwrap();
    assert_eq!(
        estimate.source,
        svalnir_core::action::ToolEstimateSource::SimctlRuntimeList
    );
    assert_eq!(estimate.bytes.get(), 123_456);
    let registry = home.registry();
    let rule = registry.producer("simulator.runtimes").unwrap();
    assert!(binding_agrees(&binding, rule.operation(), &home.path));
    let mut other = binding.clone();
    other.selection = Some(SECOND_IMAGE.to_owned());
    assert!(!binding_agrees(&other, rule.operation(), &home.path));
    other.selection = None;
    assert!(!binding_agrees(&other, rule.operation(), &home.path));
}

#[test]
fn a_runtime_that_a_device_names_is_refused() {
    let home = Home::new();
    let root = runtime_root(&home, &[(IMAGE, RUNTIME_ID), (SECOND_IMAGE, RUNTIME_ID)]);
    let tool = estimate_tool(&home, LIST_BODY);
    assert!(bind_runtime(&home, &root, Some(IMAGE), &tool).is_ok());
    runtime_device(&home, RUNTIME_ID);
    for image in [IMAGE, SECOND_IMAGE] {
        match bind_runtime(&home, &root, Some(image), &tool) {
            Err(ProducerBindError::Guard(GuardOutcome::Refused { reason, .. })) => {
                assert_eq!(reason, "runtime_in_use_by_device");
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            super::simulator_runtime_unused((&root, &home.path), image, home.principal),
            GuardOutcome::Refused {
                reason: "runtime_in_use_by_device",
                ..
            }
        ));
    }
    assert_eq!(
        super::guard_code("runtime_in_use_by_device"),
        "runtime_in_use_by_device"
    );
}

#[test]
fn an_unlisted_runtime_a_bad_selection_and_a_bad_images_plist_give_no_binding() {
    let home = Home::new();
    let root = runtime_root(&home, &[(IMAGE, RUNTIME_ID)]);
    let tool = estimate_tool(&home, LIST_BODY);
    match bind_runtime(&home, &root, Some(SECOND_IMAGE), &tool) {
        Err(ProducerBindError::Guard(GuardOutcome::Refused { reason, .. })) => {
            assert_eq!(reason, "runtime_image_not_listed");
        }
        other => panic!("{other:?}"),
    }
    for selection in [None, Some("--help"), Some("../x"), Some("")] {
        assert!(matches!(
            bind_runtime(&home, &root, selection, &tool),
            Err(ProducerBindError::SelectionNotValid)
        ));
    }
    fs::write(root.join("Images/images.plist"), b"bplist00 broken").unwrap();
    match bind_runtime(&home, &root, Some(IMAGE), &tool) {
        Err(ProducerBindError::Guard(GuardOutcome::Refused { reason, .. })) => {
            assert_eq!(reason, "runtime_images_not_readable");
        }
        other => panic!("{other:?}"),
    }
    fs::remove_file(root.join("Images/images.plist")).unwrap();
    assert!(matches!(
        bind_runtime(&home, &root, Some(IMAGE), &tool),
        Err(ProducerBindError::NoScope(report))
            if report.outcome == RootOutcome::Refused(OWNER_SCOPE_UNMARKED)
    ));
}

#[test]
fn a_tool_that_reports_no_size_gives_a_plan_with_no_estimate() {
    let home = Home::new();
    let root = runtime_root(&home, &[(IMAGE, RUNTIME_ID)]);
    for body in ["echo 'not json'", "exit 1", "echo '{}'"] {
        let tool = estimate_tool(&home, body);
        let bound = bind_runtime(&home, &root, Some(IMAGE), &tool).unwrap();
        assert_eq!(bound.binding.tool_estimate, None, "{body}");
    }
}

#[test]
fn admission_accepts_no_scope_root_but_the_system_directory_for_the_runtime_rule() {
    let home = Home::new();
    let root = runtime_root(&home, &[(IMAGE, RUNTIME_ID)]);
    let registry = home.registry();
    let rule = registry.producer("simulator.runtimes").unwrap();
    let reference = rule.rule().reference.clone();
    let check = |root: &Path, selection: Option<&str>| {
        scope_evidence(
            (&reference, OwnerOperationKind::Clear),
            root,
            (&home.path, &home.locations),
            home.principal,
            &BindingFacts::new(home.principal, selection),
        )
    };
    assert_eq!(
        check(&root, Some(IMAGE)),
        Err(super::OWNER_SCOPE_NOT_FIXED_ROOT)
    );
    assert_eq!(
        check(&home.path.join("other"), None),
        Err(super::OWNER_SCOPE_NOT_FIXED_ROOT)
    );
    assert_eq!(
        rule.spec().system_root,
        Some(svalnir_core::action::SYSTEM_SCOPE_ROOT)
    );
}

fn runtime_world_with_system_root(home: &Home) -> PathBuf {
    let root = runtime_root(
        home,
        &[(IMAGE, RUNTIME_ID), (SECOND_IMAGE, OTHER_RUNTIME_ID)],
    );
    super::set_test_system_root(Some(root.clone()));
    root
}

fn runtime_evidence(
    home: &Home,
    root: &Path,
    facts: &BindingFacts<'_>,
) -> Result<(), &'static str> {
    let registry = home.registry();
    let reference = registry
        .producer("simulator.runtimes")
        .unwrap()
        .rule()
        .reference
        .clone();
    scope_evidence(
        (&reference, OwnerOperationKind::Clear),
        root,
        (&home.path, &home.locations),
        home.principal,
        facts,
    )
}

#[test]
fn admission_of_the_runtime_rule_passes_with_the_fixture_system_root_and_checks_each_fact() {
    let home = Home::new();
    let root = runtime_world_with_system_root(&home);
    let good = BindingFacts::new(home.principal, Some(IMAGE));
    assert_eq!(runtime_evidence(&home, &root, &good), Ok(()));
    let lower = BindingFacts::new(home.principal, Some("0f3a7c22-6b1d-4e55-8a90-123456789abc"));
    assert_eq!(
        runtime_evidence(&home, &root, &lower),
        Err(super::OWNER_SELECTION_NOT_VALID)
    );
    let none = BindingFacts::new(home.principal, None);
    assert_eq!(
        runtime_evidence(&home, &root, &none),
        Err(super::OWNER_SELECTION_NOT_VALID)
    );
    let unlisted = BindingFacts::new(home.principal, Some("BBBBBBBB-6B1D-4E55-8A90-123456789ABC"));
    assert_eq!(
        runtime_evidence(&home, &root, &unlisted),
        Err("runtime_image_not_listed")
    );
    let root_owned = BindingFacts::new(Uid::new(0), Some(IMAGE));
    assert_eq!(runtime_evidence(&home, &root, &root_owned), Ok(()));
    assert_eq!(
        runtime_evidence(&home, &home.path.join("other"), &root_owned),
        Err(super::OWNER_SCOPE_OWNER_NOT_PERMITTED)
    );
    runtime_device(&home, RUNTIME_ID);
    assert_eq!(
        runtime_evidence(&home, &root, &good),
        Err("runtime_in_use_by_device")
    );
    fs::remove_file(root.join("Images/images.plist")).unwrap();
    assert_eq!(
        runtime_evidence(&home, &root, &good),
        Err(OWNER_SCOPE_UNMARKED)
    );
}

#[test]
fn a_root_owner_is_refused_for_each_scope_but_the_system_root_of_its_rule() {
    let home = Home::new();
    let root = runtime_world_with_system_root(&home);
    let registry = home.registry();
    let mise = registry
        .producer("mise.cache")
        .unwrap()
        .rule()
        .reference
        .clone();
    let facts = BindingFacts::new(Uid::new(0), None);
    assert_eq!(
        scope_evidence(
            (&mise, OwnerOperationKind::Prune),
            &root,
            (&home.path, &home.locations),
            home.principal,
            &facts
        ),
        Err(super::OWNER_SCOPE_OWNER_NOT_PERMITTED)
    );
    let estimated = BindingFacts {
        has_estimate: true,
        ..BindingFacts::new(home.principal, None)
    };
    assert_eq!(
        scope_evidence(
            (&mise, OwnerOperationKind::Prune),
            &home.path.join("x"),
            (&home.path, &home.locations),
            home.principal,
            &estimated
        ),
        Err(super::OWNER_SELECTION_NOT_VALID)
    );
}

#[test]
fn the_root_check_accepts_a_root_owner_for_the_system_root_only() {
    use crate::rules::unit::root_owner_agrees;
    let principal = Uid::new(501);
    let system = Path::new(svalnir_core::action::SYSTEM_SCOPE_ROOT);
    assert!(root_owner_agrees(system, Uid::new(0), principal));
    assert!(root_owner_agrees(system, principal, principal));
    assert!(!root_owner_agrees(system, Uid::new(502), principal));
    assert!(!root_owner_agrees(
        Path::new("/Library/Developer/CoreSimulator/Images"),
        Uid::new(0),
        principal
    ));
    assert!(!root_owner_agrees(
        Path::new("/Users/a/x"),
        Uid::new(0),
        principal
    ));
}

#[test]
fn a_device_without_a_runtime_and_a_device_in_another_set_refuse_the_runtime() {
    let home = Home::new();
    let root = runtime_root(&home, &[(IMAGE, RUNTIME_ID)]);
    let tool = estimate_tool(&home, LIST_BODY);
    let device = home
        .path
        .join("Library/Developer/CoreSimulator/Devices")
        .join(DEVICE);
    fs::create_dir_all(&device).unwrap();
    fs::write(
        device.join("device.plist"),
        format!("<?xml version=\"1.0\"?>\n<plist version=\"1.0\"><dict><key>UDID</key><string>{DEVICE}</string></dict></plist>\n"),
    )
    .unwrap();
    match bind_runtime(&home, &root, Some(IMAGE), &tool) {
        Err(ProducerBindError::Guard(GuardOutcome::Refused { reason, .. })) => {
            assert_eq!(reason, "runtime_devices_not_readable");
        }
        other => panic!("{other:?}"),
    }
    fs::remove_dir_all(home.path.join("Library/Developer/CoreSimulator")).unwrap();
    assert!(bind_runtime(&home, &root, Some(IMAGE), &tool).is_ok());
    for set in [
        "Library/Developer/XCTestDevices",
        "Library/Developer/Xcode/UserData/Previews/Simulator Devices",
    ] {
        let device = home.path.join(set).join(DEVICE);
        fs::create_dir_all(&device).unwrap();
        fs::write(
            device.join("device.plist"),
            format!("<?xml version=\"1.0\"?>\n<plist version=\"1.0\"><dict><key>UDID</key><string>{DEVICE}</string><key>runtime</key><string>{RUNTIME_ID}</string></dict></plist>\n"),
        )
        .unwrap();
        assert!(matches!(
            bind_runtime(&home, &root, Some(IMAGE), &tool),
            Err(ProducerBindError::Guard(GuardOutcome::Refused {
                reason: "runtime_in_use_by_device",
                ..
            }))
        ));
        fs::remove_dir_all(home.path.join(set)).unwrap();
    }
}

#[test]
fn a_uuid_that_two_images_have_is_refused_and_the_selection_is_upper_case() {
    let home = Home::new();
    let root = runtime_root(&home, &[(IMAGE, RUNTIME_ID), (IMAGE, OTHER_RUNTIME_ID)]);
    let tool = estimate_tool(&home, LIST_BODY);
    match bind_runtime(&home, &root, Some(IMAGE), &tool) {
        Err(ProducerBindError::Guard(GuardOutcome::Refused { reason, .. })) => {
            assert_eq!(reason, "runtime_image_ambiguous");
        }
        other => panic!("{other:?}"),
    }
    let root = runtime_root(&home, &[(IMAGE, RUNTIME_ID)]);
    let bound = bind_runtime(&home, &root, Some(&IMAGE.to_ascii_lowercase()), &tool).unwrap();
    assert_eq!(bound.binding.selection.as_deref(), Some(IMAGE));
    assert_eq!(bound.binding.arguments[3], IMAGE);
    assert!(bound.binding.tool_estimate.is_some());
}

#[test]
fn the_runtime_guard_with_no_selection_refuses() {
    let home = Home::new();
    let outcome = super::guard_of(
        super::Guard::SimulatorRuntimeUnused,
        &home.path,
        &home.path,
        home.principal,
        None,
    );
    assert!(matches!(
        outcome,
        GuardOutcome::Refused {
            reason: "owner_selection_not_valid",
            ..
        }
    ));
}

#[test]
fn a_root_of_another_owner_is_refused_for_each_caller_and_a_root_owner_for_an_unknown_rule() {
    use crate::rules::model::{DiscoveryError, DiscoveryScope};
    use crate::rules::unit::RootView;
    let home = Home::new();
    let root = home.path.join("cache");
    fs::create_dir(&root).unwrap();
    let bound = crate::rules::eviction::bind_root(&root).unwrap();
    let scope = DiscoveryScope {
        root: &bound.binding,
        principal: Uid::new(home.principal.get() + 1),
        protected_paths: &[],
        user_exclusions: &[],
    };
    let mounts = MountTable::read().unwrap();
    assert!(matches!(
        RootView::open(&scope, &mounts),
        Err(DiscoveryError::RootOwner)
    ));
    assert!(matches!(
        RootView::open_with(&scope, &mounts, Some(root.as_path())),
        Err(DiscoveryError::RootOwner)
    ));
    let registry = home.registry();
    let unknown = registry
        .rules()
        .into_iter()
        .find(|rule| rule.reference.id.as_str() == "xcode.inactive-derived-data")
        .unwrap()
        .reference
        .clone();
    assert_eq!(
        scope_evidence(
            (&unknown, OwnerOperationKind::Clear),
            Path::new(svalnir_core::action::SYSTEM_SCOPE_ROOT),
            (&home.path, &home.locations),
            home.principal,
            &BindingFacts::new(Uid::new(0), None),
        ),
        Err(super::OWNER_SCOPE_OWNER_NOT_PERMITTED)
    );
}

#[test]
fn a_device_set_that_is_a_link_refuses_the_runtime() {
    let home = Home::new();
    let root = runtime_root(&home, &[(IMAGE, RUNTIME_ID)]);
    let tool = estimate_tool(&home, LIST_BODY);
    let real = home.path.join("real-devices");
    fs::create_dir(&real).unwrap();
    let set = home.path.join("Library/Developer/XCTestDevices");
    fs::create_dir_all(set.parent().unwrap()).unwrap();
    symlink(&real, &set).unwrap();
    assert!(matches!(
        bind_runtime(&home, &root, Some(IMAGE), &tool),
        Err(ProducerBindError::Guard(GuardOutcome::Refused {
            reason: "runtime_devices_not_readable",
            ..
        }))
    ));
}

fn container_root(home: &Home) -> PathBuf {
    let root: PathBuf = home
        .path
        .join("Library/Containers/com.docker.docker/Data/vms/0/data");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("Docker.raw"), vec![1_u8; 4096]).unwrap();
    root
}

#[test]
fn the_container_rules_prune_with_fixed_arguments_and_report_their_estimate() {
    let home = Home::new();
    let registry: ReviewedRules = home.registry();
    let script: PathBuf = write_owner_script(&home.tools, "docker", "exit 0").unwrap();
    let root: PathBuf = container_root(&home);
    for (id, arguments, source) in [
        (
            "container.build-cache",
            ["builder", "prune", "--force"],
            svalnir_core::action::ToolEstimateSource::ContainerBuildCacheReport,
        ),
        (
            "container.dangling-images",
            ["image", "prune", "--force"],
            svalnir_core::action::ToolEstimateSource::ContainerImageReport,
        ),
    ] {
        let rule = registry.producer(id).unwrap();
        assert_eq!(rule.spec().estimate, Some(source), "{id}");
        assert_eq!(super::report_source(id), Some(source), "{id}");
        let binding = bind(rule, &home, false).unwrap().binding;
        assert_eq!(binding.operation, OwnerOperationKind::Prune, "{id}");
        assert_eq!(binding.arguments, arguments, "{id}");
        assert_eq!(binding.root_path.to_path_buf(), root, "{id}");
        assert_eq!(binding.executable.path.to_path_buf(), script, "{id}");
        assert!(binding.tool_estimate.is_none(), "{id}");
        assert!(
            binding_agrees(&binding, rule.operation(), &home.path),
            "{id}"
        );
    }
    assert_eq!(super::report_source("simulator.runtimes"), None);
}

#[test]
fn an_engine_executable_that_the_group_can_change_gives_no_binding() {
    let home = Home::new();
    let registry: ReviewedRules = home.registry();
    let script: PathBuf = write_owner_script(&home.tools, "docker", "exit 0").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o777)).unwrap();
    container_root(&home);
    for id in ["container.build-cache", "container.dangling-images"] {
        let rule = registry.producer(id).unwrap();
        assert!(
            matches!(bind(rule, &home, false), Err(ProducerBindError::Bind(_))),
            "{id}"
        );
    }
}

#[test]
fn only_the_two_container_rules_have_a_scope_that_is_an_observation() {
    let rule = |id: &str, revision: &str| svalnir_core::rule::RuleRef {
        id: id.parse().unwrap(),
        revision: svalnir_core::id::RuleRevisionId::new(revision).unwrap(),
    };
    for (id, revision, observed) in [
        ("container.build-cache", "r3", true),
        ("container.dangling-images", "r1", true),
        ("container.build-cache", "r2", false),
        ("container.dangling-images", "r2", false),
        ("simulator.runtimes", "r1", false),
        ("homebrew.cleanup", "r2", false),
        (crate::rules::fixture::OWNER_FIXTURE_RULE, "r1", false),
    ] {
        assert_eq!(
            super::scope_is_observation(&rule(id, revision)),
            observed,
            "{id} {revision}"
        );
    }
}
