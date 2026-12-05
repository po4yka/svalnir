//! Tests of [`super::export`]: the registry against the tables of
//! `docs/CLEANUP_RULES.md` (backlog task `RULE-01`).

use std::collections::{BTreeMap, BTreeSet};

use svalnir_core::rule::LifecycleState;

use super::ReviewedRules;
use super::export::{MarkerPlace, RuleExport, RuleFamily, export_rules};

const CLEANUP_RULES: &str = include_str!("../../../../docs/CLEANUP_RULES.md");

/// The rule of the layout catalog, whose layouts the export table names
/// by a reference to section 12.
const PROJECT_RULE: &str = "project.dependency-directory";

fn exports() -> Vec<RuleExport> {
    export_rules(&ReviewedRules::new().expect("the registry of this build"))
}

/// The text of the section or subsection whose heading line is `heading`,
/// to the next heading of the same or a higher level.
fn section<'a>(document: &'a str, heading: &str) -> &'a str {
    let level: usize = heading.chars().take_while(|c| *c == '#').count();
    let start: usize = document
        .find(&format!("\n{heading}\n"))
        .unwrap_or_else(|| panic!("no heading `{heading}`"))
        + 1;
    let body: &str = &document[start + heading.len()..];
    let end: usize = body
        .match_indices("\n#")
        .find(|(index, _)| {
            let hashes: usize = body[index + 1..].chars().take_while(|c| *c == '#').count();
            hashes <= level
        })
        .map_or(body.len(), |(index, _)| index);
    &document[start..start + heading.len() + end]
}

/// The cells of each body row of the table of `text` whose header row
/// starts with `header`.
fn table(text: &str, header: &str) -> Vec<Vec<String>> {
    let mut lines = text.lines().skip_while(|line| !line.starts_with(header));
    assert!(
        lines.next().is_some(),
        "no table with the header `{header}`"
    );
    lines
        .skip(1)
        .take_while(|line| line.starts_with('|'))
        .map(|line| {
            line.trim()
                .trim_start_matches('|')
                .trim_end_matches('|')
                .split(" | ")
                .map(|cell| cell.trim().to_owned())
                .collect()
        })
        .collect()
}

/// The text of each code span of `text`.
fn code_spans(text: &str) -> Vec<String> {
    text.split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

/// The one code span of a cell.
fn code(cell: &str) -> String {
    let spans: Vec<String> = code_spans(cell);
    assert_eq!(spans.len(), 1, "the cell `{cell}` has not one code span");
    spans[0].clone()
}

/// The layout names of `project.dependency-directory` that section 12
/// gives: `user-configured`, the table "Layouts", and the unmarked layout
/// name of each layout of "Unmarked directories".
fn project_layouts(document: &str) -> BTreeSet<String> {
    let rule: &str = section(document, "### `project.dependency-directory`");
    let table_layouts: BTreeSet<String> =
        table(rule, "| Layout | Directory | Project marker beside it |")
            .iter()
            .map(|row| code(&row[0]))
            .collect();
    let unmarked: &str = rule
        .split("**Unmarked directories:**")
        .nth(1)
        .and_then(|text| text.split("exactly these layouts:").nth(1))
        .and_then(|text| text.split(". ").next())
        .expect("the list \"Unmarked directories\" of section 12");
    // A span in parentheses is the directory of a layout, not a name.
    let unmarked_layouts: Vec<String> = code_spans(unmarked)
        .into_iter()
        .filter(|span| !unmarked.contains(&format!("(`{span}`)")))
        .map(|span| format!("{span}+unmarked"))
        .collect();
    assert_eq!(unmarked_layouts.len(), 14, "{unmarked_layouts:?}");
    let mut layouts: BTreeSet<String> = table_layouts;
    layouts.insert(svalnir_core::rule::USER_CONFIGURED_LAYOUT.to_owned());
    layouts.extend(unmarked_layouts);
    layouts
}

/// The registered rules by identity.
type Registered<'a> = BTreeMap<&'a str, &'a RuleExport>;

/// Each difference between `document` and `exports`, as one text.
fn differences(document: &str, exports: &[RuleExport]) -> Vec<String> {
    let registered: Registered<'_> = exports
        .iter()
        .map(|rule| (rule.id.as_str(), rule))
        .collect();
    let mut found: Vec<String> = export_table_differences(document, &registered);
    found.extend(section_10_differences(document, &registered));
    found.extend(owner_command_differences(document, &registered));
    found
}

/// The differences of the table "Registry export": identity, revision,
/// and layouts.
fn export_table_differences(document: &str, registered: &Registered<'_>) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let export_section: &str = section(document, "### Registry export");
    let rows: Vec<Vec<String>> = table(export_section, "| Rule ID | Revision | Layouts |");
    let documented: BTreeMap<String, (String, String)> = rows
        .iter()
        .map(|row| (code(&row[0]), (code(&row[1]), row[2].clone())))
        .collect();
    for (id, rule) in registered {
        match documented.get(*id) {
            None => found.push(format!("`{id}` is registered and not in the export table")),
            Some((revision, layouts)) => {
                if *revision != rule.revision {
                    found.push(format!(
                        "`{id}` has revision `{}` and the table gives `{revision}`",
                        rule.revision
                    ));
                }
                let expected: BTreeSet<String> = if *id == PROJECT_RULE {
                    project_layouts(document)
                } else {
                    code_spans(layouts).into_iter().collect()
                };
                let actual: BTreeSet<String> = rule
                    .layouts
                    .iter()
                    .map(|layout| layout.layout.clone())
                    .collect();
                if expected != actual {
                    found.push(format!(
                        "`{id}` has the layouts {actual:?} and the document gives {expected:?}"
                    ));
                }
            }
        }
    }
    for id in documented.keys() {
        if !registered.contains_key(id.as_str()) {
            found.push(format!("`{id}` is in the export table and not registered"));
        }
    }
    found
}

/// The differences of the table of section 10: each registered rule, and
/// each other row named as not registered.
fn section_10_differences(document: &str, registered: &Registered<'_>) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let not_registered: BTreeSet<String> = section(document, "### Registry export")
        .split(". ")
        .filter(|sentence| sentence.contains("are not registered"))
        .flat_map(code_spans)
        .collect();
    let section_10: BTreeSet<String> = table(
        section(document, "## 10. Proposed registry"),
        "| Rule ID | Intended unit |",
    )
    .iter()
    .map(|row| code(&row[0]))
    .collect();
    for id in registered.keys() {
        if !section_10.contains(*id) {
            found.push(format!(
                "`{id}` is registered and not in the table of section 10"
            ));
        }
    }
    for id in &section_10 {
        if !registered.contains_key(id.as_str()) && !not_registered.contains(id) {
            found.push(format!(
                "`{id}` is in the table of section 10, not registered, and not named as such"
            ));
        }
    }
    found
}

/// The differences of the owner command table of section 9.
fn owner_command_differences(document: &str, registered: &Registered<'_>) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let owner_rows: Vec<Vec<String>> = table(
        section(document, "### Rules with an owner operation"),
        "| Rule | Revision | Kind | Bound |",
    );
    let mut with_operation: BTreeSet<&str> = registered
        .iter()
        .filter(|(_, rule)| rule.owner_operation.is_some())
        .map(|(id, _)| *id)
        .collect();
    // A rule with more than one command has one row for each command, in
    // the sequence of the declaration.
    let mut ids: Vec<String> = Vec::new();
    for row in &owner_rows {
        let id: String = code(&row[0]);
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    for id in &ids {
        let rows: Vec<&Vec<String>> = owner_rows
            .iter()
            .filter(|row| code(&row[0]) == *id)
            .collect();
        let Some(rule) = registered.get(id.as_str()) else {
            found.push(format!("`{id}` has an owner command and is not registered"));
            continue;
        };
        with_operation.remove(id.as_str());
        for row in &rows {
            if code(&row[1]) != rule.revision {
                found.push(format!(
                    "the owner command of `{id}` names revision `{}`, and the registry has `{}`",
                    code(&row[1]),
                    rule.revision
                ));
            }
        }
        let Some(operation) = &rule.owner_operation else {
            found.push(format!("`{id}` has no owner operation in the registry"));
            continue;
        };
        let commands: Vec<(String, String, String)> = operation
            .commands
            .iter()
            .map(|command| {
                (
                    serde_json::to_value(command.kind)
                        .ok()
                        .and_then(|value| value.as_str().map(str::to_owned))
                        .unwrap_or_default(),
                    serde_json::to_value(command.bound)
                        .ok()
                        .and_then(|value| value.as_str().map(str::to_owned))
                        .unwrap_or_default(),
                    command.command_line.clone(),
                )
            })
            .collect();
        let documented: Vec<(String, String, String)> = rows
            .iter()
            .map(|row| (code(&row[2]), code(&row[3]), code(&row[5])))
            .collect();
        if commands != documented {
            found.push(format!(
                "`{id}` has the commands {commands:?} and the document gives {documented:?}"
            ));
        }
    }
    for id in with_operation {
        found.push(format!(
            "`{id}` has an owner operation that section 9 does not list"
        ));
    }
    found
}

#[test]
fn the_document_agrees_with_the_registry() {
    let found: Vec<String> = differences(CLEANUP_RULES, &exports());
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn a_registered_rule_that_the_table_does_not_list_is_a_difference() {
    let document: String = CLEANUP_RULES.replace("| `deno.gen` | `r1` | `deno-gen-v1` |\n", "");
    assert_ne!(document, CLEANUP_RULES, "the row is in the document");
    let found: Vec<String> = differences(&document, &exports());
    assert_eq!(
        found,
        ["`deno.gen` is registered and not in the export table"]
    );
}

#[test]
fn a_different_revision_is_a_difference() {
    let document: String = CLEANUP_RULES.replace(
        "| `uv.cache` | `r2` | `uv-cache`, `uv-cache-root` |",
        "| `uv.cache` | `r3` | `uv-cache`, `uv-cache-root` |",
    );
    assert_ne!(document, CLEANUP_RULES, "the row is in the document");
    let found: Vec<String> = differences(&document, &exports());
    assert_eq!(
        found,
        ["`uv.cache` has revision `r2` and the table gives `r3`"]
    );
}

#[test]
fn a_different_layout_or_owner_command_is_a_difference() {
    let document: String = CLEANUP_RULES
        .replace(
            "| `node-modules` | `node_modules` |",
            "| `node-module` | `node_modules` |",
        )
        .replace("| `prune --tools --yes` |", "| `prune --tools` |");
    assert_ne!(document, CLEANUP_RULES, "the rows are in the document");
    let found: Vec<String> = differences(&document, &exports());
    assert_eq!(found.len(), 2, "{found:#?}");
    assert!(found[0].starts_with("`project.dependency-directory` has the layouts"));
    assert!(found[1].starts_with("`mise.installs` has the commands"));
}

#[test]
fn each_layout_of_this_build_is_proposed_and_permits_no_mode() {
    for rule in exports() {
        for layout in &rule.layouts {
            assert_eq!(layout.lifecycle, LifecycleState::Proposed, "{}", rule.id);
            assert!(layout.permitted_modes.is_empty(), "{}", rule.id);
        }
    }
}

#[test]
fn a_fixture_lifecycle_state_shows_the_permitted_modes() {
    let lifecycle = LifecycleState::ManualActionValidated {
        evidence: svalnir_core::rule::PromotionEvidence {
            record: "test-fixture/export".to_owned(),
        },
    };
    let registry: ReviewedRules =
        ReviewedRules::with_fixture_lifecycle(&lifecycle).expect("the fixture registry");
    let rules: Vec<RuleExport> = export_rules(&registry);
    let project: &RuleExport = rules
        .iter()
        .find(|rule| rule.id == PROJECT_RULE)
        .expect("the project rule");
    let node: &super::export::LayoutExport = project
        .layouts
        .iter()
        .find(|layout| layout.layout == "node-modules")
        .expect("the layout `node-modules`");
    assert_eq!(node.lifecycle, lifecycle);
    assert_eq!(
        serde_json::to_value(&node.permitted_modes).expect("the modes"),
        serde_json::json!(["inspection", "manual_eviction"])
    );
}

#[test]
fn the_markers_of_the_reviewed_data_are_exported() {
    let rules: Vec<RuleExport> = exports();
    let get = |id: &str| -> &RuleExport {
        rules
            .iter()
            .find(|rule| rule.id == id)
            .unwrap_or_else(|| panic!("no rule `{id}`"))
    };

    // The owner operation of uv: the scope root has `CACHEDIR.TAG`.
    let uv: &RuleExport = get("uv.cache");
    assert_eq!(uv.family, RuleFamily::Cache);
    let root = uv
        .markers
        .iter()
        .find(|marker| marker.place == MarkerPlace::Root)
        .expect("the marker of the scope root");
    assert_eq!(root.layout.as_deref(), Some("uv-cache-root"));
    assert_eq!(root.any_of[0].path.as_deref(), Some("CACHEDIR.TAG"));
    assert_eq!(
        root.any_of[0].prefix.as_deref(),
        Some("Signature: 8a477f597d28d172789f06886806bc55")
    );
    assert_eq!(
        uv.owner_operation
            .as_ref()
            .expect("the owner operation")
            .commands[0]
            .command_line,
        "cache prune --no-config --cache-dir ROOT"
    );

    // A clear rule with two siblings that are both necessary.
    let berry: &RuleExport = get("yarn.berry-cache");
    assert_eq!(berry.family, RuleFamily::Clear);
    assert_eq!(berry.markers.len(), 2);
    assert!(
        berry
            .markers
            .iter()
            .all(|marker| marker.place == MarkerPlace::BesideRoot && marker.any_of.len() == 1)
    );

    // A layout of the catalog: the project markers and the inner marker.
    let project: &RuleExport = get(PROJECT_RULE);
    let site: Vec<_> = project
        .markers
        .iter()
        .filter(|marker| marker.layout.as_deref() == Some("mkdocs-site"))
        .collect();
    assert_eq!(site.len(), 2, "{site:?}");
    assert_eq!(site[0].place, MarkerPlace::Project);
    assert_eq!(site[1].place, MarkerPlace::Unit);
    assert_eq!(
        site[1].any_of[0].path.as_deref(),
        Some("search/search_index.json")
    );

    // A rule with no marker constant has none.
    assert_eq!(get("git.linked-worktree").markers, []);
    assert_eq!(get("maven.repository").markers, []);
}
