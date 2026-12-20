use super::{
    ActionButton, ButtonVariant, MAX_PATH_CHARS, StorageScreen, Tokens, caption, date_text,
    format_bytes, middle_ellipsis, storage_schedule, to_hsla, tokens,
};
use crate::{
    data::{
        live_records::system_time,
        model::ScanState,
        store::archive::{self, Archive, PAGE},
    },
    viz::session::clock_seconds_text,
};
use gpui_kit::{
    AnyElement, AppContext as _, AsyncApp, Context, IntoElement, ParentElement, SharedString,
    Styled, TestSupportExt as _,
    component::{h_flex, v_flex},
    div,
    prelude::*,
};
use svalnir_agent::{
    client::scan_compare::{
        CategoryChanges, ChildChanges, ComparisonOutcome, EntryContent, NotComparableReason,
        SavedScanEntry, ScanComparison,
    },
    scan::ScanCompletion,
};
use svalnir_core::{observation::Coverage, quantity::ByteDelta};

fn stamp(entry: &SavedScanEntry) -> String {
    let at = system_time(entry.finished_at);
    format!("{} {}", date_text(at, None), clock_seconds_text(at, None))
}

fn size(bytes: u64) -> String {
    let (value, unit) = format_bytes(bytes);
    format!("{value} {unit}")
}

fn signed(change: ByteDelta) -> String {
    let sign = match change.get().signum() {
        1 => "+",
        -1 => "−",
        _ => "",
    };
    format!("{sign}{}", size(change.magnitude().get()))
}

fn differences(result: &ScanComparison) -> Vec<String> {
    let (totals, categories, children) = match &result.outcome {
        ComparisonOutcome::Comparable {
            totals,
            categories,
            children,
        } => (totals, categories, children),
        ComparisonOutcome::NotComparable { reason, .. } => {
            return vec![
                match reason {
                    NotComparableReason::ScanNotFound => "A snapshot is no longer available.",
                    NotComparableReason::UnreadableRecord => {
                        "This version cannot read one of the scans."
                    }
                    NotComparableReason::DifferentRoots => "Select scans of the same folder.",
                    NotComparableReason::DifferentRootIdentity => {
                        "The folder or volume identity changed."
                    }
                    NotComparableReason::IncompleteCoverage => {
                        "Both scans must have complete coverage."
                    }
                }
                .to_owned(),
            ];
        }
    };
    let mut lines = Vec::new();
    if let (Some(before), Some(after)) = (&result.before, &result.after) {
        lines.push(format!("{} → {}", stamp(before), stamp(after)));
    }
    lines.push(format!(
        "Allocated space  {} → {}  ({})",
        size(totals.before.allocated_bytes.get()),
        size(totals.after.allocated_bytes.get()),
        signed(totals.change.allocated_bytes),
    ));
    lines.push(format!(
        "Logical size  {} → {}  ({})",
        size(totals.before.logical_bytes.get()),
        size(totals.after.logical_bytes.get()),
        signed(totals.change.logical_bytes)
    ));
    match children.as_ref() {
        ChildChanges::Available { root_files, rows } => {
            let changes = rows
                .iter()
                .filter_map(|row| {
                    let change = row.change.as_ref()?.allocated_bytes;
                    (change.get() != 0).then_some((change, &row.name))
                })
                .collect::<Vec<_>>();
            lines.push(format!(
                "Files directly in this folder  {}   ·   {} folders changed",
                signed(root_files.change.allocated_bytes),
                changes.len()
            ));
            for (delta, name) in changes.iter().take(5) {
                lines.push(format!(
                    "{}  {}",
                    signed(*delta),
                    middle_ellipsis(&name.to_path_buf().to_string_lossy(), MAX_PATH_CHARS)
                ));
            }
            if rows.iter().any(|row| row.change.is_none()) {
                lines.push("Some folder sizes are incomplete.".into());
            }
        }
        ChildChanges::Unavailable { .. } => {
            lines.push("Folder changes need two complete directory indexes.".into());
        }
    }
    match categories {
        CategoryChanges::Available { rows, .. } => {
            let mut changes = rows
                .iter()
                .filter(|r| r.figures.change.allocated_bytes.get() != 0)
                .collect::<Vec<_>>();
            changes.sort_by_key(|row| {
                std::cmp::Reverse(row.figures.change.allocated_bytes.get().unsigned_abs())
            });
            for row in changes.iter().take(5) {
                lines.push(format!(
                    "{}  {}",
                    row.category.display_name(),
                    signed(row.figures.change.allocated_bytes)
                ));
            }
        }
        CategoryChanges::Unavailable { .. } => {
            lines.push("Comparable categories are unavailable.".into());
        }
    }
    lines
}

fn line(id: String, text: String, tokens: &Tokens) -> AnyElement {
    let visible = text.clone();
    div()
        .id(SharedString::from(id))
        .test_support()
        .aria_label(text)
        .text_size(tokens::TEXT_CAPTION)
        .text_color(to_hsla(tokens.muted_foreground))
        .child(visible)
        .into_any_element()
}

fn button(id: impl Into<SharedString>, label: &'static str) -> ActionButton {
    ActionButton::new(id, label).variant(ButtonVariant::Quiet)
}

impl StorageScreen {
    fn open_snapshot(&mut self, entry: &SavedScanEntry, cx: &mut Context<Self>) {
        let source = self.model.read(cx).source();
        let Some(request) = self.model.update(cx, super::AppModel::begin_open) else {
            return;
        };
        let id = entry.scan_id.clone();
        let model = self.model.clone();
        cx.spawn(async move |this, cx: &mut AsyncApp| {
            let result = cx
                .background_spawn(async move {
                    let directory = source
                        .monitoring_directory()
                        .ok_or("History is unavailable.")?;
                    archive::open(directory, &id)
                })
                .await;
            let root = result.as_ref().ok().map(|summary| summary.root.clone());
            if model.update(cx, |model, cx| model.finish_open(request, result, cx)) {
                let _alive = this
                    .update(cx, |screen, cx| {
                        screen.chosen_root = root;
                        screen.choice_problem = None;
                        screen.path_stack.clear();
                        screen.table.reset();
                        screen.selected.1.clear();
                        screen.scale = None;
                        screen.focused = None;
                        screen.other_open = false;
                        cx.notify();
                    })
                    .is_ok();
            }
        })
        .detach();
    }

    fn snapshot_row(
        &self,
        index: usize,
        entry: &SavedScanEntry,
        cx: &Context<Self>,
        tokens: &Tokens,
    ) -> AnyElement {
        let model = self.model.read(cx);
        let archive = &model.archive;
        let path = entry.root.to_path_buf().display().to_string();
        let (readable, detail) = match &entry.content {
            EntryContent::Available {
                totals,
                coverage,
                completion,
                ..
            } => {
                let state =
                    if *coverage == Coverage::Complete && *completion == ScanCompletion::Finished {
                        "complete"
                    } else {
                        "partial"
                    };
                (
                    true,
                    format!("{} allocated · {state}", size(totals.allocated_bytes.get())),
                )
            }
            EntryContent::Unavailable { .. } => (false, "Unreadable scan".into()),
        };
        let selected = archive
            .anchor
            .as_ref()
            .is_some_and(|first| first.scan_id == entry.scan_id);
        let open = entry.clone();
        let compare = entry.clone();
        let mut controls = h_flex()
            .flex_wrap()
            .items_center()
            .gap(tokens::SPACE_2)
            .child(line(
                format!("snapshot-detail-{index}"),
                format!("{} · {detail}", stamp(entry)),
                tokens,
            ))
            .child(
                button(format!("snapshot-open-{index}"), "Open")
                    .disabled(
                        !readable
                            || archive.pending.opening
                            || matches!(model.scan, ScanState::Running { .. }),
                    )
                    .on_click(cx.listener(move |screen, _, _, cx| screen.open_snapshot(&open, cx))),
            )
            .child(
                button(
                    format!("snapshot-compare-{index}"),
                    if selected {
                        "Selected"
                    } else if archive.anchor.is_some() {
                        "Compare with selection"
                    } else {
                        "Compare…"
                    },
                )
                .disabled(!readable || selected || archive.pending.comparing)
                .on_click(cx.listener(move |screen, _, _, cx| {
                    screen.model.update(cx, |model, cx| {
                        model.select_snapshot(Some(compare.clone()), cx);
                    });
                })),
            );
        if archive.root.is_none() {
            let root = entry.root.clone();
            controls = controls.child(
                button(format!("snapshot-root-{index}"), "This folder").on_click(cx.listener(
                    move |screen, _, _, cx| {
                        screen
                            .model
                            .update(cx, |model, cx| model.set_page(Some(root.clone()), 0, cx));
                    },
                )),
            );
        }
        v_flex()
            .gap(tokens::SPACE_1)
            .child(
                div()
                    .id(SharedString::from(format!("snapshot-path-{index}")))
                    .test_support()
                    .aria_label(path.clone())
                    .text_size(tokens::TEXT_CAPTION)
                    .child(middle_ellipsis(&path, MAX_PATH_CHARS)),
            )
            .child(controls)
            .into_any_element()
    }

    fn pages(archive: &Archive, cx: &Context<Self>) -> AnyElement {
        let mut controls = h_flex().gap(tokens::SPACE_2).flex_wrap();
        for (id, label, enabled, offset) in [
            (
                "snapshot-newer",
                "Newer",
                archive.offset > 0,
                archive.offset.saturating_sub(PAGE),
            ),
            (
                "snapshot-older",
                "Older",
                archive.older,
                archive.offset.saturating_add(PAGE),
            ),
        ] {
            controls = controls.child(
                button(id, label)
                    .disabled(!enabled || archive.pending.reading)
                    .on_click(cx.listener(move |screen, _, _, cx| {
                        screen.model.update(cx, |model, cx| {
                            model.set_page(model.archive.root.clone(), offset, cx);
                        });
                    })),
            );
        }
        if archive.root.is_some() {
            controls = controls.child(button("snapshot-all", "All folders").on_click(cx.listener(
                |screen, _, _, cx| {
                    screen.model.update(cx, |model, cx| {
                        model.select_snapshot(None, cx);
                        model.set_page(None, 0, cx);
                    });
                },
            )));
        }
        controls.into_any_element()
    }

    pub(super) fn saved_scans(&self, cx: &Context<Self>, tokens: &Tokens) -> Option<AnyElement> {
        let archive = &self.model.read(cx).archive;
        let schedule = archive.schedule.as_ref()?;
        let mut panel = v_flex()
            .gap(tokens::SPACE_2)
            .child(storage_schedule::schedule(schedule, tokens))
            .child(
                h_flex().child(
                    button(
                        "snapshot-toggle",
                        if archive.expanded {
                            "Hide saved scans"
                        } else {
                            "Saved scans and comparison…"
                        },
                    )
                    .on_click(cx.listener(|screen, _, _, cx| {
                        screen.model.update(cx, |model, cx| {
                            model.archive.expanded = !model.archive.expanded;
                            if model.archive.expanded {
                                model.refresh_archive(true, cx);
                            }
                            cx.notify();
                        });
                    })),
                ),
            );
        if !archive.expanded {
            return Some(panel.into_any_element());
        }
        if let Some(first) = &archive.anchor {
            panel = panel
                .child(caption(
                    "snapshot-anchor",
                    format!(
                        "Select another scan of this folder to compare with {}.",
                        stamp(first)
                    ),
                    tokens,
                ))
                .child(
                    h_flex().child(button("snapshot-clear", "Clear selection").on_click(
                        cx.listener(|screen, _, _, cx| {
                            screen
                                .model
                                .update(cx, |model, cx| model.select_snapshot(None, cx));
                        }),
                    )),
                );
        }
        if let Some(comparison) = &archive.comparison {
            let lines = match comparison {
                Ok(result) => differences(result),
                Err(error) => vec![format!("Comparison failed. {error}")],
            };
            for (index, text) in lines.into_iter().enumerate() {
                panel = panel.child(line(format!("snapshot-change-{index}"), text, tokens));
            }
        } else if archive.pending.comparing {
            panel = panel.child(caption(
                "snapshot-comparing",
                "Comparing saved scans…",
                tokens,
            ));
        }
        if let Some(error) = &archive.error {
            panel = panel.child(caption(
                "snapshot-error",
                format!("Cannot read scan history. {error}"),
                tokens,
            ));
        } else if archive.entries.is_empty() {
            panel = panel.child(caption(
                "snapshot-empty",
                if archive.pending.reading {
                    "Reading scan history…"
                } else {
                    "No saved scans on this page."
                },
                tokens,
            ));
        }
        for (index, entry) in archive.entries.iter().enumerate() {
            panel = panel.child(self.snapshot_row(index, entry, cx, tokens));
        }
        Some(panel.child(Self::pages(archive, cx)).into_any_element())
    }
}
