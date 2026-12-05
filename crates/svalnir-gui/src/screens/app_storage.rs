use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gpui_kit::{
    AnyElement, App, AsyncApp, Context, Entity, IntoElement, ParentElement, SharedString, Styled,
    TestSupportExt as _,
    component::{
        IconName, Sizable as _, h_flex,
        table::{Table, TableBody, TableHeader, TableRow},
        v_flex,
    },
    div, img,
    prelude::*,
    px, relative,
};
use svalnir_agent::apps::orphans::ORPHAN_EVIDENCE;
use svalnir_agent::apps::storage::{ApplicationStorage, STORAGE_NOTE, SizeView};

use super::common::{
    CardWidth, ago, body_line, caption, card, cell, failed_body, head, mono_text, skeleton_rows,
    wide_table,
};
use crate::data::app_storage::{AppStorageSnapshot, OrphanRow};
use crate::data::store::AppModel;
use crate::theme::palette::{category_color, neutral_color};
use crate::theme::tokens::{self, Tokens, to_hsla};
use crate::ui::action_button::{ActionButton, ButtonVariant};
use crate::ui::provenance::ProvenanceLine;
use crate::ui::surface::ShellHeader;

pub const STORAGE_SPAN: usize = 13;
pub const COMPACT_STORAGE_SPAN: usize = 8;
pub const ORPHAN_SPAN: usize = 13;

const READ_TEXT: &str = "Read measures each application bundle in the application folders and the data that evidence connects to it, and lists the Library entries that no application claims. It writes nothing and can take a minute.";
const ORPHANS_NOTE: &str = "The list is read-only and has no removal mode: Storage can put a selected entry in a manual Trash plan.";

#[derive(Debug)]
pub struct AppStorageView {
    model: Entity<AppModel>,
    reading: bool,
    snapshot: Option<Result<AppStorageSnapshot, String>>,
}

impl AppStorageView {
    #[must_use]
    pub const fn new(model: Entity<AppModel>) -> Self {
        Self {
            model,
            reading: false,
            snapshot: None,
        }
    }

    pub fn read(&mut self, cx: &mut Context<Self>) {
        if self.reading {
            return;
        }
        self.reading = true;
        cx.notify();
        let source = self.model.read(cx).source();
        cx.spawn(async move |this, cx: &mut AsyncApp| {
            let snapshot = cx
                .background_spawn(async move { source.application_storage() })
                .await;
            if this
                .update(cx, |view, cx| {
                    view.reading = false;
                    view.snapshot = Some(snapshot);
                    cx.notify();
                })
                .is_err()
            {
                tracing::debug!("the window closed before the application storage read finished");
            }
        })
        .detach();
    }
}

#[must_use]
pub fn size_text(size: Option<SizeView>) -> String {
    size.map_or_else(
        || "\u{2014}".to_owned(),
        |size| {
            format!(
                "{}{}",
                super::common::bytes_text(&crate::data::model::Measured::Value(size.bytes)),
                if size.complete { "" } else { " or more" }
            )
        },
    )
}

#[must_use]
pub fn bar_shares(row: &ApplicationStorage, largest: u64) -> (f32, f32) {
    if largest == 0 {
        return (0.0, 0.0);
    }
    #[expect(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        reason = "a share of a bar needs no exact byte count"
    )]
    let share = |bytes: u64| (bytes as f64 / largest as f64) as f32;
    (
        share(row.bundle_size.map_or(0, |size| size.bytes)),
        share(row.data_size.map_or(0, |size| size.bytes)),
    )
}

fn row_label(row: &ApplicationStorage) -> String {
    format!(
        "{}, bundle {}, data {} in {} entries",
        row.name,
        size_text(row.bundle_size),
        size_text(row.data_size),
        row.data_entries
    )
}

fn two_part_bar(row: &ApplicationStorage, largest: u64, dark: bool, tokens: &Tokens) -> AnyElement {
    let (bundle, data) = bar_shares(row, largest);
    h_flex()
        .w_full()
        .h(px(8.0))
        .rounded_full()
        .overflow_hidden()
        .bg(to_hsla(tokens.border))
        .child(
            div()
                .h_full()
                .w(relative(bundle))
                .bg(to_hsla(category_color(0, dark))),
        )
        .child(
            div()
                .h_full()
                .w(relative(data))
                .bg(to_hsla(neutral_color(dark))),
        )
        .into_any_element()
}

fn storage_table(
    snapshot: &AppStorageSnapshot,
    compact: bool,
    dark: bool,
    mono: &SharedString,
    tokens: &Tokens,
) -> AnyElement {
    let span: usize = if compact {
        COMPACT_STORAGE_SPAN
    } else {
        STORAGE_SPAN
    };
    let largest: u64 = snapshot
        .applications
        .iter()
        .map(ApplicationStorage::total)
        .max()
        .unwrap_or(0);
    let rows = snapshot
        .applications
        .iter()
        .enumerate()
        .map(|(index, row)| {
            let name = v_flex()
                .id(SharedString::from(format!("app-storage-name-{index}")))
                .test_support()
                .aria_label(row_label(row))
                .min_w_0()
                .child(div().text_size(tokens::TEXT_BODY).child(row.name.clone()))
                .when_some(row.identifier.clone(), |this, identifier| {
                    this.child(mono_text(identifier, mono, true, tokens))
                });
            TableRow::new()
                .id(SharedString::from(format!("app-storage-row-{index}")))
                .child(cell(
                    h_flex()
                        .gap_2()
                        .min_w_0()
                        .when_some(
                            snapshot.icons.get(index).cloned().flatten(),
                            |this, icon| this.child(img(icon).size(px(16.0)).flex_none()),
                        )
                        .child(name),
                    4,
                    false,
                ))
                .child(cell(
                    mono_text(size_text(row.bundle_size), mono, false, tokens),
                    2,
                    true,
                ))
                .child(cell(
                    mono_text(
                        size_text(row.data_size),
                        mono,
                        row.data_entries == 0,
                        tokens,
                    ),
                    2,
                    true,
                ))
                .when(!compact, |this| {
                    this.child(cell(two_part_bar(row, largest, dark, tokens), 3, false))
                        .child(cell(
                            mono_text(
                                row.last_used
                                    .clone()
                                    .unwrap_or_else(|| "Not read".to_owned()),
                                mono,
                                true,
                                tokens,
                            ),
                            2,
                            false,
                        ))
                })
        });
    let table = Table::new()
        .small()
        .accessibility_label("Installed applications by bundle and data size")
        .child(
            TableHeader::new().child(
                TableRow::new()
                    .child(head("Application", 4, false, tokens))
                    .child(head("Bundle", 2, true, tokens))
                    .child(head("Data", 2, true, tokens))
                    .when(!compact, |this| {
                        this.child(head("Bundle and data", 3, false, tokens))
                            .child(head("Last used", 2, false, tokens))
                    }),
            ),
        )
        .child(TableBody::new().children(rows));
    wide_table("app-storage-table", span, table)
}

fn read_button(view: &Entity<AppStorageView>, reading: bool, read: bool) -> AnyElement {
    let reader: Entity<AppStorageView> = view.clone();
    ActionButton::new("app-storage-read", if read { "Read again" } else { "Read" })
        .accessible_label("Read the application storage")
        .variant(ButtonVariant::Secondary)
        .loading(reading)
        .on_click(move |_, _, cx| {
            reader.update(cx, AppStorageView::read);
        })
        .into_any_element()
}

fn storage_card(
    view: &Entity<AppStorageView>,
    state: &AppStorageView,
    compact: bool,
    dark: bool,
    mono: &SharedString,
    tokens: &Tokens,
) -> AnyElement {
    let header: ShellHeader = ShellHeader::new(IconName::HardDrive, "Application storage")
        .subtitle("Allocated size of each bundle and of its data")
        .aside(read_button(view, state.reading, state.snapshot.is_some()));
    let body: AnyElement = match &state.snapshot {
        None if state.reading => skeleton_rows(5),
        None => caption("app-storage-intro", READ_TEXT, tokens),
        Some(Err(reason)) => failed_body("app-storage-value", reason, tokens),
        Some(Ok(snapshot)) => {
            let mut body = v_flex().gap(tokens::SPACE_3);
            if snapshot.applications.is_empty() {
                body = body.child(body_line(
                    "app-storage-empty",
                    "The application folders have no application bundle.",
                    true,
                    tokens,
                ));
            } else {
                body = body.child(storage_table(snapshot, compact, dark, mono, tokens));
            }
            body = body.child(caption("app-storage-note", STORAGE_NOTE, tokens));
            if snapshot.truncated {
                body = body.child(caption(
                    "app-storage-truncated",
                    "The inventory reached its bound; some applications are not listed.",
                    tokens,
                ));
            }
            if !snapshot.full_disk_access {
                body = body.child(caption(
                    "app-storage-access",
                    "Without Full Disk Access, the data in containers and group containers is not measured, so a data size can be low.",
                    tokens,
                ));
            }
            body.child(
                ProvenanceLine::new(snapshot.source, snapshot.captured_at, "application folders")
                    .id("app-storage-provenance"),
            )
            .into_any_element()
        }
    };
    card(header, body)
}

fn changed_text(modified_unix_s: Option<i64>, now: SystemTime) -> String {
    modified_unix_s
        .and_then(|seconds| u64::try_from(seconds).ok())
        .map_or_else(
            || "\u{2014}".to_owned(),
            |seconds| ago(UNIX_EPOCH + Duration::from_secs(seconds), now),
        )
}

fn orphan_table(rows: &[OrphanRow], mono: &SharedString, tokens: &Tokens) -> AnyElement {
    let now: SystemTime = SystemTime::now();
    let body = rows.iter().enumerate().map(|(index, row)| {
        TableRow::new()
            .id(SharedString::from(format!("app-orphan-row-{index}")))
            .child(cell(
                mono_text(row.path.display().to_string(), mono, false, tokens),
                6,
                false,
            ))
            .child(cell(mono_text(row.location, mono, true, tokens), 3, false))
            .child(cell(
                mono_text(changed_text(row.modified_unix_s, now), mono, true, tokens),
                2,
                false,
            ))
            .child(cell(
                mono_text(size_text(row.size), mono, false, tokens),
                2,
                true,
            ))
    });
    let table = Table::new()
        .small()
        .accessibility_label("Library entries that no installed application claims")
        .child(
            TableHeader::new().child(
                TableRow::new()
                    .child(head("Entry", 6, false, tokens))
                    .child(head("Location", 3, false, tokens))
                    .child(head("Changed", 2, false, tokens))
                    .child(head("Size", 2, true, tokens)),
            ),
        )
        .child(TableBody::new().children(body));
    wide_table("app-orphan-table", ORPHAN_SPAN, table)
}

#[must_use]
pub fn left_out_lines(snapshot: &AppStorageSnapshot) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    if snapshot.recent_left_out > 0 {
        lines.push(format!(
            "{} entries changed in the last 30 days and are not listed.",
            snapshot.recent_left_out
        ));
    }
    if snapshot.launch_services_claimed > 0 {
        lines.push(format!(
            "{} entries are not listed because Launch Services knows an application for the name.",
            snapshot.launch_services_claimed
        ));
    }
    if !snapshot.launch_services_read {
        lines.push(
            "Launch Services could not be read, so only the installed applications claim names."
                .to_owned(),
        );
    }
    for location in &snapshot.locations_not_read {
        lines.push(format!("Not read: {location}."));
    }
    lines
}

fn orphans_card(state: &AppStorageView, mono: &SharedString, tokens: &Tokens) -> AnyElement {
    let header: ShellHeader = ShellHeader::new(IconName::Folder, "Data of removed applications")
        .subtitle("Library entries that no installed application claims, unchanged for 30 days");
    let body: AnyElement = match &state.snapshot {
        None if state.reading => skeleton_rows(3),
        None => caption(
            "app-orphans-intro",
            "Read in Application storage also reads this list.",
            tokens,
        ),
        Some(Err(reason)) => failed_body("app-orphans-value", reason, tokens),
        Some(Ok(snapshot)) => {
            let mut body = v_flex().gap(tokens::SPACE_3);
            if snapshot.orphans.is_empty() {
                body = body.child(body_line(
                    "app-orphans-empty",
                    "No Library entry is left without an application.",
                    true,
                    tokens,
                ));
            } else {
                body = body.child(orphan_table(&snapshot.orphans, mono, tokens));
            }
            body = body.child(caption("app-orphans-evidence", ORPHAN_EVIDENCE, tokens));
            for (index, line) in left_out_lines(snapshot).into_iter().enumerate() {
                body = body.child(caption(
                    SharedString::from(format!("app-orphans-left-out-{index}")),
                    line,
                    tokens,
                ));
            }
            body.child(caption("app-orphans-note", ORPHANS_NOTE, tokens))
                .into_any_element()
        }
    };
    card(header, body)
}

#[must_use]
pub fn storage_cards(
    view: &Entity<AppStorageView>,
    compact: bool,
    dark: bool,
    mono: &SharedString,
    tokens: &Tokens,
    cx: &App,
) -> [(CardWidth, AnyElement); 2] {
    let state: &AppStorageView = view.read(cx);
    [
        (
            CardWidth::Full,
            storage_card(view, state, compact, dark, mono, tokens),
        ),
        (CardWidth::Full, orphans_card(state, mono, tokens)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::app_storage::fixture;

    #[test]
    fn the_bar_shares_are_parts_of_the_largest_total() {
        let snapshot = fixture(SystemTime::now());
        let largest: u64 = snapshot
            .applications
            .iter()
            .map(ApplicationStorage::total)
            .max()
            .unwrap();
        let (bundle, data) = bar_shares(&snapshot.applications[0], largest);
        assert!((bundle + data - 1.0).abs() < 1e-6);
        let (_, none) = bar_shares(&snapshot.applications[4], largest);
        assert_eq!(none, 0.0);
        assert_eq!(bar_shares(&snapshot.applications[0], 0), (0.0, 0.0));
    }

    #[test]
    fn the_left_out_lines_name_each_cause() {
        let mut snapshot = fixture(SystemTime::now());
        snapshot.launch_services_read = false;
        let lines = left_out_lines(&snapshot);
        assert_eq!(lines.len(), 5);
        assert!(lines[2].starts_with("Launch Services could not be read"));
        assert_eq!(size_text(None), "\u{2014}");
    }
}
