use std::path::PathBuf;

use serde::Serialize;
use svalnir_agent::client::scan_compare::{
    CategoriesUnavailable, CategoryChanges, ChildChanges, ChildState, ComparisonOutcome,
    EntryContent, FigureChange, SavedScanEntry, ScanComparison, Side, SignedFigures,
    compare_saved_scans, saved_scan_list,
};
use svalnir_agent::store::{QueryLimit, Store, StoreError};
use svalnir_core::id::ScanId;
use svalnir_core::observation::Coverage;
use svalnir_core::quantity::ByteDelta;

use super::{CommandFailure, Invocation};
use crate::cli::{ScanDiffArgs, ScanListArgs};
use crate::environment::Environment;
use crate::output::{ErrorBody, ErrorFamily, ErrorStage, ExitStatus, Kind, NextAction};
use crate::text::{escape, human_bytes, put_line, table};

const TEXT_CHILD_LIMIT: usize = 20;

const PARTIAL_NOTE: &str = "The totals of a partial scan are a sum of the measured part only.";

fn store_error(error: &StoreError) -> ErrorBody {
    ErrorBody {
        code: "state_store_unavailable".into(),
        family: ErrorFamily::Recording,
        stage: ErrorStage::Storage,
        message: format!("the catalog store gave an error: {error}"),
        fields: &[],
        operation_id: None,
        plan_id: None,
        next_action: NextAction::None,
    }
}

fn existing_store(environment: &Environment) -> Result<Option<Store>, ErrorBody> {
    let path: PathBuf = environment.catalog_path()?;
    match std::fs::metadata(&path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => return Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(ErrorBody {
                code: "state_store_unavailable".into(),
                family: ErrorFamily::Recording,
                stage: ErrorStage::Storage,
                message: format!("the catalog store cannot be inspected: {}", error.kind()),
                fields: &[],
                operation_id: None,
                plan_id: None,
                next_action: NextAction::None,
            });
        }
    }
    let (options, _) = super::scan::catalog_limits();
    Store::open(&path, &options)
        .map(Some)
        .map_err(|error| store_error(&error))
}

#[derive(Debug, Serialize)]
struct ListView {
    scans: Vec<SavedScanEntry>,
    note: &'static str,
}

fn coverage_text(content: &EntryContent) -> String {
    match content {
        EntryContent::Available {
            coverage: Coverage::Complete,
            ..
        } => "complete".to_owned(),
        EntryContent::Available {
            completion,
            coverage,
            region_causes,
            regions_omitted,
            ..
        } => {
            let mut causes: Vec<String> = vec![super::scan::wire_name(completion)];
            causes.extend(region_causes.iter().map(super::scan::wire_name));
            let more: String = if regions_omitted.get() > 0 {
                format!(", {regions_omitted} more regions")
            } else {
                String::new()
            };
            format!(
                "{} ({}{more})",
                escape(coverage.as_str()),
                causes.join(", ")
            )
        }
        EntryContent::Unavailable { .. } => "unreadable record".to_owned(),
    }
}

fn entry_line(entry: &SavedScanEntry) -> Vec<String> {
    let (allocated, logical, entries) = match &entry.content {
        EntryContent::Available { totals, .. } => (
            human_bytes(totals.allocated_bytes.get()),
            human_bytes(totals.logical_bytes.get()),
            totals.entries.to_string(),
        ),
        EntryContent::Unavailable { .. } => (
            "unavailable".to_owned(),
            "unavailable".to_owned(),
            "-".to_owned(),
        ),
    };
    vec![
        entry.scan_id.to_string(),
        entry.started_at.to_string(),
        allocated,
        logical,
        entries,
        coverage_text(&entry.content),
        entry.root.display_label(),
    ]
}

const ENTRY_HEADERS: [&str; 7] = [
    "SCAN",
    "STARTED",
    "ALLOCATED",
    "LOGICAL",
    "ENTRIES",
    "COVERAGE",
    "ROOT",
];
const ENTRY_RIGHT: [bool; 7] = [false, false, true, true, true, false, false];

impl ListView {
    fn render(&self) -> String {
        let mut out = String::new();
        if self.scans.is_empty() {
            out.push_str("No saved scan. Save one with `svalnir scan PATH --save`.\n");
            return out;
        }
        let rows: Vec<Vec<String>> = self.scans.iter().map(entry_line).collect();
        out.push_str(&table(&ENTRY_HEADERS, &ENTRY_RIGHT, &rows));
        put_line!(out, "{}", self.note);
        out
    }
}

pub(crate) fn list(
    arguments: &ScanListArgs,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    let scans: Vec<SavedScanEntry> = match existing_store(invocation.environment)? {
        Some(store) => {
            let limit: QueryLimit =
                QueryLimit::new(arguments.limit).map_err(|error| store_error(&error))?;
            saved_scan_list(&store, limit).map_err(|error| store_error(&error))?
        }
        None => Vec::new(),
    };
    let view = ListView {
        scans,
        note: PARTIAL_NOTE,
    };
    invocation.emit(Kind::Report, &view, ListView::render)?;
    Ok(ExitStatus::Success)
}

fn scan_id(text: &str, fields: &'static [&'static str]) -> Result<ScanId, ErrorBody> {
    ScanId::new(text).map_err(|_| ErrorBody {
        code: "invalid_scan_id".into(),
        family: ErrorFamily::Request,
        stage: ErrorStage::Arguments,
        message: "the scan ID is not valid; use an ID that `svalnir scan list` prints".to_owned(),
        fields,
        operation_id: None,
        plan_id: None,
        next_action: NextAction::CorrectRequest,
    })
}

fn signed_bytes(value: ByteDelta) -> String {
    let sign: &str = if value.get() < 0 { "-" } else { "+" };
    format!("{sign}{}", human_bytes(value.magnitude().get()))
}

fn change_cells(change: &SignedFigures) -> [String; 3] {
    [
        signed_bytes(change.allocated_bytes),
        signed_bytes(change.logical_bytes),
        format!("{:+}", change.entries),
    ]
}

fn side_names(scans: &[Side]) -> String {
    scans
        .iter()
        .map(|side| match side {
            Side::Before => "before",
            Side::After => "after",
        })
        .collect::<Vec<&str>>()
        .join(" and ")
}

fn figure_row(label: String, change: &FigureChange) -> Vec<String> {
    let [allocated, logical, entries] = change_cells(&change.change);
    vec![
        label,
        human_bytes(change.before.allocated_bytes.get()),
        human_bytes(change.after.allocated_bytes.get()),
        allocated,
        logical,
        entries,
    ]
}

const CHANGE_HEADERS: [&str; 6] = ["", "BEFORE", "AFTER", "ALLOCATED", "LOGICAL", "ENTRIES"];
const CHANGE_RIGHT: [bool; 6] = [false, true, true, true, true, true];

fn render_comparison(comparison: &ScanComparison) -> String {
    let mut out = String::new();
    let entries: Vec<Vec<String>> = [&comparison.before, &comparison.after]
        .into_iter()
        .flatten()
        .map(entry_line)
        .collect();
    out.push_str(&table(&ENTRY_HEADERS, &ENTRY_RIGHT, &entries));
    match &comparison.outcome {
        ComparisonOutcome::NotComparable { reason, scans } => {
            let reason: String = super::scan::wire_name(reason);
            if scans.is_empty() {
                put_line!(out, "\nNot comparable: {reason}.");
            } else {
                put_line!(out, "\nNot comparable: {reason} ({}).", side_names(scans));
            }
        }
        ComparisonOutcome::Comparable {
            totals,
            categories,
            children,
        } => {
            out.push_str("\nTotals; the change is after minus before\n");
            out.push_str(&table(
                &CHANGE_HEADERS,
                &CHANGE_RIGHT,
                &[figure_row("Total".to_owned(), totals)],
            ));
            render_categories(categories, &mut out);
            render_children(children, &mut out);
            let partial: bool = [&comparison.before, &comparison.after]
                .into_iter()
                .flatten()
                .any(|entry| {
                    !matches!(
                        entry.content,
                        EntryContent::Available {
                            coverage: Coverage::Complete,
                            ..
                        }
                    )
                });
            if partial {
                put_line!(out, "{PARTIAL_NOTE}");
            }
        }
    }
    out
}

fn render_categories(categories: &CategoryChanges, out: &mut String) {
    match categories {
        CategoryChanges::Available { list_version, rows } => {
            put_line!(
                out,
                "\nStorage categories (list version {list_version}); an attribution, not a reclaim figure"
            );
            let rows: Vec<Vec<String>> = rows
                .iter()
                .filter(|row| {
                    row.figures.before != row.figures.after || row.figures.after.entries.get() > 0
                })
                .map(|row| figure_row(row.category.display_name().to_owned(), &row.figures))
                .collect();
            out.push_str(&table(&CHANGE_HEADERS, &CHANGE_RIGHT, &rows));
        }
        CategoryChanges::Unavailable { cause, scans } => {
            let reason: &str = match cause {
                CategoriesUnavailable::NoCategories => "no category totals",
                CategoriesUnavailable::ListVersionDiffers => "category lists of different versions",
            };
            if scans.is_empty() {
                put_line!(out, "\nStorage categories: unavailable ({reason}).");
            } else {
                put_line!(
                    out,
                    "\nStorage categories: unavailable ({reason} in the {} scan).",
                    side_names(scans)
                );
            }
        }
    }
}

fn state_text(state: ChildState) -> &'static str {
    match state {
        ChildState::Changed => "changed",
        ChildState::Added => "added",
        ChildState::Removed => "removed",
        ChildState::NotInBeforeIndex => "not in the index of before",
        ChildState::NotInAfterIndex => "not in the index of after",
    }
}

fn render_children(children: &ChildChanges, out: &mut String) {
    match children {
        ChildChanges::Available { root_files, rows } => {
            out.push_str("\nDirect children of the root, from the directory index of each scan\n");
            let mut lines: Vec<Vec<String>> =
                vec![figure_row("Files in this folder".to_owned(), root_files)];
            lines.extend(rows.iter().take(TEXT_CHILD_LIMIT).map(|row| {
                let size = |figures: Option<svalnir_agent::client::scan_compare::ChildFigures>| {
                    figures.map_or_else(
                        || "-".to_owned(),
                        |figures| {
                            let partial: &str = if figures.partial { " (partial)" } else { "" };
                            format!(
                                "{}{partial}",
                                human_bytes(figures.figures.allocated_bytes.get())
                            )
                        },
                    )
                };
                let [allocated, logical, entries] = row.change.as_ref().map_or_else(
                    || {
                        [
                            "unknown".to_owned(),
                            "unknown".to_owned(),
                            "unknown".to_owned(),
                        ]
                    },
                    change_cells,
                );
                vec![
                    format!("{} ({})", row.name.display_label(), state_text(row.state)),
                    size(row.before),
                    size(row.after),
                    allocated,
                    logical,
                    entries,
                ]
            }));
            out.push_str(&table(&CHANGE_HEADERS, &CHANGE_RIGHT, &lines));
            if rows.len() > TEXT_CHILD_LIMIT {
                put_line!(
                    out,
                    "  {} more rows; the JSON form has each row.",
                    rows.len() - TEXT_CHILD_LIMIT
                );
            }
        }
        ChildChanges::Unavailable { scans, .. } => put_line!(
            out,
            "\nDirect children of the root: unavailable (no directory index in the {} scan).",
            side_names(scans)
        ),
    }
}

pub(crate) fn diff(
    arguments: &ScanDiffArgs,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    let before: ScanId = scan_id(&arguments.before, &["before"])?;
    let after: ScanId = scan_id(&arguments.after, &["after"])?;
    let comparison: ScanComparison = match existing_store(invocation.environment)? {
        Some(store) => {
            compare_saved_scans(&store, &before, &after).map_err(|error| store_error(&error))?
        }
        None => ScanComparison {
            before: None,
            after: None,
            outcome: ComparisonOutcome::NotComparable {
                reason: svalnir_agent::client::scan_compare::NotComparableReason::ScanNotFound,
                scans: vec![Side::Before, Side::After],
            },
        },
    };
    invocation.emit(Kind::Report, &comparison, render_comparison)?;
    Ok(ExitStatus::Success)
}
