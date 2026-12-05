use gpui_kit::{
    AnyElement, FontWeight, IntoElement, ParentElement, SharedString, Styled, TestSupportExt as _,
    component::{
        Sizable as _,
        table::{Table, TableBody, TableHeader, TableRow},
        v_flex,
    },
    div,
    prelude::*,
};
use svalnir_agent::rules::projects::RecencyState;
use svalnir_agent::rules::projects_view::{CheckoutRow, ProjectRow, ProjectsView};
use svalnir_agent::rules::worktrees::{Landed, WorktreeVerdict};

use super::common::{bytes_text, caption, cell, head, mono_text, wide_table};
use crate::data::model::Measured;
use crate::theme::tokens::{self, Tokens};

pub const PROJECTS_SPAN: usize = 13;

const PROJECTS_NOTE: &str = "One row for each project directory with a generated directory, and for each repository with linked worktrees, in the search roots. The unit total is the allocated size of the measured units; the activity is the busiest state of the units of the project. The view changes nothing.";

#[must_use]
pub const fn activity_text(activity: Option<RecencyState>) -> &'static str {
    match activity {
        Some(RecencyState::Quiet) => "Quiet",
        Some(RecencyState::Active) => "Active",
        Some(RecencyState::Busy) => "Busy",
        None => "Not known",
    }
}

#[must_use]
pub fn checkout_text(checkout: &CheckoutRow) -> String {
    let branch: &str = checkout.branch.as_deref().unwrap_or("detached");
    let verdict: &str = match checkout.verdict {
        WorktreeVerdict::HasWork => "has work",
        WorktreeVerdict::NotKnown => "work not known",
        WorktreeVerdict::NoWorkSeen => "no work seen",
    };
    let landed: &str = match checkout.landed {
        Some(Landed::Yes) => "landed",
        Some(Landed::No) => "not landed",
        None => "landed not known",
    };
    format!("{branch}, {verdict}, {landed}")
}

#[must_use]
pub fn units_text(row: &ProjectRow) -> String {
    if row.units == 0 {
        return "No unit".to_owned();
    }
    let measured: u64 = row.units.saturating_sub(row.units_not_measured);
    let total: String = bytes_text(&Measured::Value(row.unit_bytes));
    if row.units_not_measured > 0 {
        format!(
            "{total} in {measured} units, {} not measured",
            row.units_not_measured
        )
    } else {
        format!("{total} in {measured} units")
    }
}

fn project_cell(row: &ProjectRow, mono: &SharedString, tokens: &Tokens) -> AnyElement {
    v_flex()
        .min_w_0()
        .child(mono_text(
            row.project.display().to_string(),
            mono,
            false,
            tokens,
        ))
        .when_some(
            row.repository
                .as_ref()
                .filter(|repository| **repository != row.project),
            |this, repository| {
                this.child(mono_text(
                    format!("Repository {}", repository.display()),
                    mono,
                    true,
                    tokens,
                ))
            },
        )
        .into_any_element()
}

fn checkouts_cell(row: &ProjectRow, mono: &SharedString, tokens: &Tokens) -> AnyElement {
    if row.checkouts.is_empty() {
        return mono_text("No linked worktree", mono, true, tokens).into_any_element();
    }
    v_flex()
        .min_w_0()
        .children(row.checkouts.iter().map(|checkout| {
            mono_text(checkout_text(checkout), mono, false, tokens).into_any_element()
        }))
        .into_any_element()
}

#[must_use]
pub fn projects_block(
    view: Option<&ProjectsView>,
    mono: &SharedString,
    tokens: &Tokens,
) -> Option<AnyElement> {
    let view: &ProjectsView = view?;
    let rows = view.projects.iter().enumerate().map(|(index, row)| {
        TableRow::new()
            .id(SharedString::from(format!("cleanup-project-row-{index}")))
            .child(cell(project_cell(row, mono, tokens), 5, false))
            .child(cell(
                mono_text(activity_text(row.activity), mono, false, tokens),
                2,
                false,
            ))
            .child(cell(
                mono_text(units_text(row), mono, false, tokens),
                3,
                true,
            ))
            .child(cell(checkouts_cell(row, mono, tokens), 3, false))
    });
    let table = Table::new()
        .small()
        .accessibility_label(format!(
            "{} projects in the search roots",
            view.projects.len()
        ))
        .child(
            TableHeader::new().child(
                TableRow::new()
                    .child(head("Project", 5, false, tokens))
                    .child(head("Activity", 2, false, tokens))
                    .child(head("Units", 3, true, tokens))
                    .child(head("Checkouts", 3, false, tokens)),
            ),
        )
        .child(TableBody::new().children(rows));
    Some(
        v_flex()
            .id("cleanup-projects")
            .test_support()
            .gap(tokens::SPACE_2)
            .pb(tokens::SPACE_4)
            .child(
                div()
                    .text_size(tokens::TEXT_DATA)
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("Projects"),
            )
            .child(if view.projects.is_empty() {
                caption(
                    "cleanup-projects-empty",
                    "No project directory with a generated directory and no repository with linked worktrees is in the search roots.",
                    tokens,
                )
                .into_any_element()
            } else {
                wide_table("cleanup-projects-table", PROJECTS_SPAN, table)
            })
            .when(view.truncated, |this| {
                this.child(caption(
                    "cleanup-projects-truncated",
                    "More projects exist than the view lists.",
                    tokens,
                ))
            })
            .child(caption("cleanup-projects-note", PROJECTS_NOTE, tokens))
            .into_any_element(),
    )
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn row(units: u64, not_measured: u64) -> ProjectRow {
        ProjectRow {
            project: PathBuf::from("/Users/fixture/src/app"),
            repository: None,
            checkouts: Vec::new(),
            activity: None,
            units,
            unit_bytes: 2_000_000,
            units_not_measured: not_measured,
        }
    }

    #[test]
    fn a_unit_total_names_the_units_that_were_not_measured() {
        assert_eq!(units_text(&row(0, 0)), "No unit");
        assert!(units_text(&row(3, 1)).ends_with("in 2 units, 1 not measured"));
    }

    #[test]
    fn the_fixture_inspection_has_projects() {
        let snapshot = crate::actions::fixture_cleanup::snapshot();
        assert_eq!(snapshot.projects.map(|view| view.projects.len()), Some(3));
    }

    #[test]
    fn a_checkout_says_its_branch_its_verdict_and_landed() {
        let checkout = CheckoutRow {
            path: None,
            branch: None,
            verdict: WorktreeVerdict::NoWorkSeen,
            landed: Some(Landed::Yes),
        };
        assert_eq!(checkout_text(&checkout), "detached, no work seen, landed");
        assert_eq!(activity_text(None), "Not known");
    }
}
