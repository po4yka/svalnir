//! The export of the rule declarations of the registry, which
//! `svalnir policy rules` prints (`docs/INTERFACES.md` section 4,
//! `docs/CLEANUP_RULES.md` section 10, "Registry export").
//!
//! The export is a reading of the constants of this build. It reads no
//! file, runs no producer tool, and resolves no root: a root is the
//! approved root of the declaration, relative to its base, and a marker is
//! the marker of the reviewed data of the rule module.

use serde::Serialize;
use svalnir_core::action::ExecutorRole;
use svalnir_core::quantity::Nanoseconds;
use svalnir_core::rule::owner::{
    EnvironmentDeclaration, ExecutableLocation, InterpreterLocation, OwnerOperation, ParameterPart,
};
use svalnir_core::rule::{
    ApprovedRoot, DeletionMethod, HardLinkPolicy, LifecycleState, Rule, RuleMode, RuleRegistry,
};

use super::caches::Marker;
use super::clear::RootMarker;
use super::projects::{MarkerKind, ProjectLayout};
use super::registry::ReviewedRules;

/// The schema version of the export. A change of a field name or of the
/// meaning of a field gives a new version.
pub const RULE_EXPORT_SCHEMA_VERSION: u32 = 1;

/// The module of the registry that declares a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleFamily {
    /// `svalnir.expired-temporary`.
    ExpiredTemporary,
    /// `xcode.inactive-derived-data`.
    XcodeDerivedData,
    /// A package and build cache rule of section 10.
    Cache,
    /// `project.dependency-directory`.
    Project,
    /// A rule of the data that only its owner tool removes.
    OwnerTool,
    /// `git.linked-worktree`.
    Worktree,
    /// A rule that has only an owner operation.
    OwnerOperation,
    /// A clear rule.
    Clear,
    /// `models.store-inventory`.
    ModelStore,
    /// `application.cache-inventory` ([`super::app_caches`]).
    ApplicationCaches,
}

/// Where a marker is, relative to the unit or to the root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MarkerPlace {
    /// Below the root of the rule.
    Root,
    /// In the directory that holds the root.
    BesideRoot,
    /// In the unit.
    Unit,
    /// In the directory that holds the unit: the project directory.
    Project,
}

/// What one form of a marker must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MarkerForm {
    /// A directory at `path`.
    Directory,
    /// A regular file at `path`.
    File,
    /// A regular file at `path` that starts with `prefix`.
    FileWithPrefix,
    /// The unit itself is a directory. `path` is `null`.
    UnitIsDirectory,
    /// A child of the root whose name has the text `path`.
    ChildNameContains,
    /// A regular file or a directory at `path`.
    Entry,
}

/// One form of a marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MarkerAlternative {
    /// What the entry must be.
    pub form: MarkerForm,
    /// The name, the pattern, or the relative path of the entry. A
    /// component `ID` or `VERSION` stands for each name at that place.
    pub path: Option<String>,
    /// The first bytes of the file, for [`MarkerForm::FileWithPrefix`].
    pub prefix: Option<String>,
}

/// One marker requirement: the place must have one of the alternatives.
/// Two requirements of the same place and layout are both necessary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MarkerRequirement {
    /// Where the entry is.
    pub place: MarkerPlace,
    /// The layout that the requirement applies to, or `null` for each
    /// layout of the rule.
    pub layout: Option<String>,
    /// The alternatives. One of them is sufficient.
    pub any_of: Vec<MarkerAlternative>,
}

/// One command of an owner operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OwnerCommandExport {
    /// The kind: `prune` or `clear`.
    pub kind: svalnir_core::action::OwnerOperationKind,
    /// The bound of the review: `within_scope` or `unbounded`.
    pub bound: svalnir_core::action::OwnerOperationBound,
    /// The arguments after the executable, as typed parts.
    pub arguments: Vec<ParameterPart>,
    /// The arguments as one text, with `ROOT` for the scope root and
    /// `HOME` for the home directory, as the table of
    /// `docs/CLEANUP_RULES.md` section 9 gives them.
    pub command_line: String,
    /// The expected effect statement.
    pub expected_effect: String,
}

/// The owner operation of a rule revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OwnerOperationExport {
    /// The executable locations, in the sequence that the plan builder
    /// examines them.
    pub executables: Vec<ExecutableLocation>,
    /// The declared interpreters of a script executable.
    pub interpreters: Vec<InterpreterLocation>,
    /// The commands, one for each kind.
    pub commands: Vec<OwnerCommandExport>,
    /// The fixed environment beside `HOME` and `PATH`.
    pub environment: Vec<EnvironmentDeclaration>,
    /// The deadline of a command.
    pub command_deadline_ns: Nanoseconds,
}

/// One layout of a rule revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LayoutExport {
    /// The stable layout name.
    pub layout: String,
    /// The lifecycle state, a constant of the declaration.
    pub lifecycle: LifecycleState,
    /// The hard-link policy of a unit of the layout.
    pub hard_links: HardLinkPolicy,
    /// The modes of the rule that the state permits. Empty for a
    /// `proposed` layout.
    pub permitted_modes: Vec<RuleMode>,
}

/// One approved root of a rule revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RootExport {
    /// The base and the path below it.
    #[serde(flatten)]
    pub root: ApprovedRoot,
    /// Whether the root is in a location that macOS guards, so that a
    /// discovery or an inspection examines it only with Full Disk Access
    /// (`docs/CLEANUP_RULES.md` section 4).
    pub needs_full_disk_access: bool,
}

/// The export of one registered rule revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleExport {
    /// The rule identity.
    pub id: String,
    /// The implementation revision.
    pub revision: String,
    /// The module of the registry that declares the rule.
    pub family: RuleFamily,
    /// The producer of the data.
    pub producer: String,
    /// The layouts, each with its lifecycle state.
    pub layouts: Vec<LayoutExport>,
    /// The modes of the implementation.
    pub modes: Vec<RuleMode>,
    /// The approved roots of the declaration, each relative to its base,
    /// with `needs_full_disk_access`.
    pub roots: Vec<RootExport>,
    /// The deletion method.
    pub deletion_method: DeletionMethod,
    /// The executor role.
    pub executor: ExecutorRole,
    /// The marker requirements of the reviewed data of the rule. A rule
    /// whose module checks its data with no marker constant (the rules of
    /// the owner tools and `git.linked-worktree`) has none.
    pub markers: Vec<MarkerRequirement>,
    /// The owner operation, or `null` for a rule with none.
    pub owner_operation: Option<OwnerOperationExport>,
}

/// The export of each registered rule revision, in the sequence of
/// [`RuleRegistry::rules`].
#[must_use]
pub fn export_rules(registry: &ReviewedRules) -> Vec<RuleExport> {
    registry
        .rules()
        .into_iter()
        .map(|rule| export_rule(registry, rule))
        .collect()
}

fn export_rule(registry: &ReviewedRules, rule: &Rule) -> RuleExport {
    let id: &str = rule.reference.id.as_str();
    let family: RuleFamily = family_of(registry, id);
    let mut markers: Vec<MarkerRequirement> = match family {
        RuleFamily::ExpiredTemporary => vec![
            requirement(MarkerPlace::Root, None, vec![file(super::ROOT_MARKER_NAME)]),
            requirement(MarkerPlace::Unit, None, vec![file(super::ITEM_RECORD_NAME)]),
        ],
        RuleFamily::XcodeDerivedData => vec![requirement(
            MarkerPlace::Project,
            None,
            vec![file(super::xcode::INFO_PLIST)],
        )],
        RuleFamily::Cache => registry
            .cache(id)
            .into_iter()
            .flat_map(|cache| cache.spec().roots.iter())
            .flat_map(|root| root.units.iter())
            .map(|unit| {
                requirement(
                    MarkerPlace::Unit,
                    Some(unit.layout),
                    vec![cache_marker(unit.marker)],
                )
            })
            .collect(),
        RuleFamily::Project => registry
            .projects()
            .table()
            .iter()
            .flat_map(project_markers)
            .collect(),
        RuleFamily::Clear => registry
            .clear_rule(id)
            .into_iter()
            .flat_map(|clear| clear_markers(clear.spec().layout, clear.spec().marker))
            .collect(),
        RuleFamily::OwnerTool
        | RuleFamily::Worktree
        | RuleFamily::OwnerOperation
        | RuleFamily::ModelStore
        | RuleFamily::ApplicationCaches => Vec::new(),
    };
    let producer = registry
        .producer(id)
        .filter(|producer| producer.rule().reference == rule.reference);
    if let Some(producer) = producer {
        // The scope root of the owner operation has the markers of the
        // producer; its layout is the layout of the scope root.
        if !producer.spec().markers.is_empty() {
            markers.push(MarkerRequirement {
                place: MarkerPlace::Root,
                layout: producer.layout().map(|support| support.layout.clone()),
                any_of: producer
                    .spec()
                    .markers
                    .iter()
                    .map(|marker| cache_marker(*marker))
                    .collect(),
            });
        }
    }
    RuleExport {
        id: id.to_owned(),
        revision: rule.reference.revision.as_str().to_owned(),
        family,
        producer: rule.owner.producer.clone(),
        layouts: rule
            .layouts
            .iter()
            .map(|support| LayoutExport {
                layout: support.layout.clone(),
                lifecycle: support.lifecycle.clone(),
                hard_links: support.hard_links.clone(),
                permitted_modes: rule
                    .modes
                    .iter()
                    .filter(|mode| support.permits(mode))
                    .cloned()
                    .collect(),
            })
            .collect(),
        modes: rule.modes.clone(),
        roots: rule
            .roots
            .iter()
            .map(|root| RootExport {
                needs_full_disk_access: root.needs_full_disk_access(),
                root: root.clone(),
            })
            .collect(),
        deletion_method: rule.deletion_method.clone(),
        executor: rule.executor.clone(),
        markers,
        owner_operation: registry
            .owner_operation(&rule.reference)
            .map(owner_operation),
    }
}

fn family_of(registry: &ReviewedRules, id: &str) -> RuleFamily {
    if id == super::EXPIRED_TEMPORARY_RULE_ID {
        RuleFamily::ExpiredTemporary
    } else if id == super::XCODE_DERIVED_DATA_RULE_ID {
        RuleFamily::XcodeDerivedData
    } else if registry.cache(id).is_some() {
        RuleFamily::Cache
    } else if id == super::projects::PROJECT_RULE_ID {
        RuleFamily::Project
    } else if registry
        .owner_tools()
        .rules()
        .iter()
        .any(|rule| rule.reference.id.as_str() == id)
    {
        RuleFamily::OwnerTool
    } else if id == super::worktrees::WORKTREE_RULE_ID {
        RuleFamily::Worktree
    } else if registry.clear_rule(id).is_some() {
        RuleFamily::Clear
    } else if id == super::models::MODEL_STORE_RULE_ID {
        RuleFamily::ModelStore
    } else if id == super::app_caches::APP_CACHE_RULE_ID {
        RuleFamily::ApplicationCaches
    } else {
        RuleFamily::OwnerOperation
    }
}

fn requirement(
    place: MarkerPlace,
    layout: Option<&str>,
    any_of: Vec<MarkerAlternative>,
) -> MarkerRequirement {
    MarkerRequirement {
        place,
        layout: layout.map(str::to_owned),
        any_of,
    }
}

fn alternative(form: MarkerForm, path: Option<&str>) -> MarkerAlternative {
    MarkerAlternative {
        form,
        path: path.map(str::to_owned),
        prefix: None,
    }
}

fn file(path: &str) -> MarkerAlternative {
    alternative(MarkerForm::File, Some(path))
}

fn directory(path: &str) -> MarkerAlternative {
    alternative(MarkerForm::Directory, Some(path))
}

fn cache_marker(marker: Marker) -> MarkerAlternative {
    match marker {
        Marker::ChildDirectory(path) => directory(path),
        Marker::Directory => alternative(MarkerForm::UnitIsDirectory, None),
        Marker::File(path) | Marker::RootOrUserFile(path) => file(path),
        Marker::FilePrefix { file, prefix } => MarkerAlternative {
            form: MarkerForm::FileWithPrefix,
            path: Some(file.to_owned()),
            prefix: Some(String::from_utf8_lossy(prefix).into_owned()),
        },
    }
}

fn clear_markers(layout: &str, marker: RootMarker) -> Vec<MarkerRequirement> {
    let layout: Option<&str> = Some(layout);
    match marker {
        RootMarker::None => Vec::new(),
        RootMarker::Sibling(name) => {
            vec![requirement(
                MarkerPlace::BesideRoot,
                layout,
                vec![directory(name)],
            )]
        }
        // Each sibling is necessary, so each is a requirement of its own.
        RootMarker::SiblingsAll(names) => names
            .iter()
            .map(|name| requirement(MarkerPlace::BesideRoot, layout, vec![directory(name)]))
            .collect(),
        RootMarker::AnyChild(names) => vec![requirement(
            MarkerPlace::Root,
            layout,
            names.iter().map(|name| directory(name)).collect(),
        )],
        RootMarker::ChildNameContains(text) => vec![requirement(
            MarkerPlace::Root,
            layout,
            vec![alternative(MarkerForm::ChildNameContains, Some(text))],
        )],
        RootMarker::ChildFile(names) => vec![requirement(
            MarkerPlace::Root,
            layout,
            names.iter().map(|name| file(name)).collect(),
        )],
        RootMarker::SiblingAny(names) => vec![requirement(
            MarkerPlace::BesideRoot,
            layout,
            names.iter().map(|name| directory(name)).collect(),
        )],
        RootMarker::ChildHolds(name) => vec![requirement(
            MarkerPlace::Root,
            layout,
            vec![alternative(
                MarkerForm::Entry,
                Some(&format!("CHILD/{name}")),
            )],
        )],
        RootMarker::AnyEntry(names) => vec![requirement(
            MarkerPlace::Root,
            layout,
            names
                .iter()
                .map(|name| alternative(MarkerForm::Entry, Some(name)))
                .collect(),
        )],
        RootMarker::SiblingFile(name) => {
            vec![requirement(
                MarkerPlace::BesideRoot,
                layout,
                vec![file(name)],
            )]
        }
        RootMarker::NuGetPackage => vec![requirement(
            MarkerPlace::Root,
            layout,
            vec![file(&format!(
                "ID/VERSION/{}",
                super::clear::NUGET_METADATA
            ))],
        )],
    }
}

fn project_markers(layout: &ProjectLayout) -> Vec<MarkerRequirement> {
    let name: Option<&str> = Some(layout.layout);
    let mut requirements: Vec<MarkerRequirement> = Vec::new();
    if !layout.project_markers.is_empty() {
        requirements.push(requirement(
            MarkerPlace::Project,
            name,
            layout
                .project_markers
                .iter()
                .map(|marker| match marker.kind {
                    MarkerKind::File => file(marker.name),
                    MarkerKind::Directory => directory(marker.name),
                })
                .collect(),
        ));
    }
    if let Some(inner) = layout.inner_marker {
        requirements.push(requirement(MarkerPlace::Unit, name, vec![file(inner)]));
    }
    if let Some(project_file) = layout.project_file {
        requirements.push(requirement(
            MarkerPlace::Project,
            name,
            vec![file(project_file)],
        ));
    }
    requirements
}

/// The arguments of a command as one text, with `ROOT`, `HOME`, and
/// `ROOT_NAME` (the last component of the scope root) for the typed
/// parameters.
#[must_use]
pub fn command_line(arguments: &[ParameterPart]) -> String {
    arguments
        .iter()
        .map(|part| match part {
            ParameterPart::Literal(text) => text.as_str(),
            ParameterPart::ScopeRoot => "ROOT",
            ParameterPart::HomeDirectory => "HOME",
            ParameterPart::ScopeRootName => "ROOT_NAME",
            ParameterPart::Selection => "SELECTION",
        })
        .collect::<Vec<&str>>()
        .join(" ")
}

fn owner_operation(operation: &OwnerOperation) -> OwnerOperationExport {
    OwnerOperationExport {
        executables: operation.executables.clone(),
        interpreters: operation.interpreters.clone(),
        commands: operation
            .commands
            .iter()
            .map(|command| OwnerCommandExport {
                kind: command.kind,
                bound: command.bound,
                arguments: command.arguments.clone(),
                command_line: command_line(&command.arguments),
                expected_effect: command.expected_effect.clone(),
            })
            .collect(),
        environment: operation.environment.clone(),
        command_deadline_ns: operation.command_deadline,
    }
}
