//! The folder table of the Storage screen (backlog task `STOR-09`;
//! `DESIGN.md` §5, "Folder table"): the children of the open folder below
//! the folder chart, with sort, a name filter, share bars, and a detail
//! panel of the selected row.

use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::{Sizable as _, h_flex, v_flex};
use gpui_kit::{
    AnyElement, AppContext as _, Context, Entity, FocusHandle, Hsla, InteractiveElement as _,
    IntoElement, ParentElement, Role, SharedString, StatefulInteractiveElement as _, Styled,
    TestSupportExt as _, Window, div, px, relative,
};

use super::{StorageScreen, caption, list_mark_after};
use crate::data::model::{ChildSize, ScanSummary, SizeMetric};
use crate::theme::tokens::{self, Tokens, to_hsla};
use crate::ui::action_button::{ActionButton, ButtonSize, ButtonVariant};
use crate::ui::data_state::{UNAVAILABLE_TEXT, date_text, format_bytes};
use crate::ui::row_actions::{
    PathSource, RowAction, listed_menu, path_keys, perform, preview_keys,
};
use svalnir_core::storage::StorageCategory;

/// The most rows that the table draws; the filter finds the others.
pub const MAX_SHOWN_ROWS: usize = 200;

/// The height of the scroll area of the rows: about ten rows.
const ROWS_HEIGHT: f32 = 440.0;

/// A column of the folder table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableColumn {
    /// The name.
    Name,
    /// The size in the shown metric.
    Size,
    /// The number of names below a folder.
    Items,
    /// The modification time.
    Modified,
    /// The storage category.
    Category,
}

impl TableColumn {
    /// Each column, in the order of the header.
    pub const ALL: [Self; 5] = [
        Self::Name,
        Self::Size,
        Self::Items,
        Self::Modified,
        Self::Category,
    ];

    /// The header text.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Name => "Name",
            Self::Size => "Size",
            Self::Items => "Items",
            Self::Modified => "Modified",
            Self::Category => "Category",
        }
    }

    /// The words of the order of the column, for its accessible label.
    #[must_use]
    pub const fn order_text(self, descending: bool) -> &'static str {
        match (self, descending) {
            (Self::Name | Self::Category, false) => "from A to Z",
            (Self::Name | Self::Category, true) => "from Z to A",
            (Self::Size, true) => "from the largest",
            (Self::Size, false) => "from the smallest",
            (Self::Items, true) => "from the most items",
            (Self::Items, false) => "from the fewest items",
            (Self::Modified, true) => "from the newest",
            (Self::Modified, false) => "from the oldest",
        }
    }

    const fn id(self) -> &'static str {
        match self {
            Self::Name => "folder-table-sort-name",
            Self::Size => "folder-table-sort-size",
            Self::Items => "folder-table-sort-items",
            Self::Modified => "folder-table-sort-modified",
            Self::Category => "folder-table-sort-category",
        }
    }
}

/// The sort of the folder table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TableSort {
    /// The sorted column.
    pub column: TableColumn,
    /// Whether the largest, the newest, or the last name comes first.
    pub descending: bool,
}

impl Default for TableSort {
    fn default() -> Self {
        Self {
            column: TableColumn::Size,
            descending: true,
        }
    }
}

impl TableSort {
    /// The sort after a press of the header of `column`: the same column
    /// reverses the order; another column starts with names from A and
    /// with the largest, the most, or the newest first.
    #[must_use]
    pub fn pressed(self, column: TableColumn) -> Self {
        if self.column == column {
            Self {
                column,
                descending: !self.descending,
            }
        } else {
            Self {
                column,
                descending: !matches!(column, TableColumn::Name | TableColumn::Category),
            }
        }
    }
}

/// The positions in `children` of the rows of the table: the children
/// whose name has `filter` (with no case), in the order of `sort` with the
/// name as the tie break, and then the groups of the index, which keep
/// their order. An unknown value sorts after each known one.
#[must_use]
pub fn table_rows(
    children: &[ChildSize],
    metric: SizeMetric,
    sort: TableSort,
    filter: &str,
) -> Vec<usize> {
    let needle: String = filter.trim().to_lowercase();
    let passes =
        |child: &ChildSize| needle.is_empty() || child.name.to_lowercase().contains(&needle);
    let mut rows: Vec<usize> = (0..children.len())
        .filter(|&index| children[index].group.is_none() && passes(&children[index]))
        .collect();
    rows.sort_by(|&a, &b| {
        let (left, right) = (&children[a], &children[b]);
        let by_name = || left.name.to_lowercase().cmp(&right.name.to_lowercase());
        let order = match sort.column {
            TableColumn::Name => by_name(),
            TableColumn::Size => left.size(metric).cmp(&right.size(metric)),
            TableColumn::Items => known_first(left.entries, right.entries, sort.descending),
            TableColumn::Modified => known_first(left.modified, right.modified, sort.descending),
            TableColumn::Category => known_first(
                left.category.map(StorageCategory::display_name),
                right.category.map(StorageCategory::display_name),
                sort.descending,
            ),
        };
        let order = if sort.descending {
            order.reverse()
        } else {
            order
        };
        order.then_with(by_name)
    });
    rows.extend(
        (0..children.len()).filter(|&index| children[index].group.is_some() && needle.is_empty()),
    );
    rows
}

/// The order of two values with a value before no value, in each
/// direction: `descending` reverses the result later, so the unknown case
/// is reversed here first.
fn known_first<T: Ord>(left: Option<T>, right: Option<T>, descending: bool) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (left, right) {
        (Some(left), Some(right)) => left.cmp(&right),
        (None, None) => Ordering::Equal,
        (Some(_), None) => {
            if descending {
                Ordering::Greater
            } else {
                Ordering::Less
            }
        }
        (None, Some(_)) => {
            if descending {
                Ordering::Less
            } else {
                Ordering::Greater
            }
        }
    }
}

/// The share of `bytes` in `total`, from 0 to 1.
#[must_use]
pub fn share_of(bytes: u64, total: u64) -> f32 {
    if total == 0 {
        return 0.0;
    }
    #[expect(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        reason = "a share bar needs no exact bytes, and the ratio is within 0 to 1"
    )]
    let share: f32 = (bytes as f64 / total as f64).clamp(0.0, 1.0) as f32;
    share
}

/// The state of the table of one screen.
#[derive(Default)]
pub struct TableState {
    /// The sort.
    pub sort: TableSort,
    /// The row that the keyboard marks, as a position in the shown rows.
    pub mark: usize,
    /// The path of the selected row, whose detail panel shows.
    pub selected: Option<PathBuf>,
    /// The name filter field; made at the first render, which has a window.
    pub filter: Option<Entity<InputState>>,
    /// The focus stop of the rows.
    pub focus: Option<FocusHandle>,
}

impl std::fmt::Debug for TableState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TableState")
            .field("sort", &self.sort)
            .field("mark", &self.mark)
            .field("selected", &self.selected)
            .finish_non_exhaustive()
    }
}

impl TableState {
    /// Clears the mark and the selection, for another folder.
    pub fn reset(&mut self) {
        self.mark = 0;
        self.selected = None;
    }
}

/// The text of a size.
fn size_text(bytes: u64) -> String {
    let (text, unit) = format_bytes(bytes);
    format!("{text} {unit}")
}

/// The source text of a row for the detail panel.
fn source_text(summary: &ScanSummary, child: &ChildSize) -> String {
    if summary.remeasured.contains(&child.path) {
        "Measured again after an operation".to_owned()
    } else if summary.from_index() {
        summary.index.as_ref().map_or_else(
            || "This scan".to_owned(),
            |index| format!("Index of the scan of {}", index.root.display()),
        )
    } else {
        "This scan".to_owned()
    }
}

/// The tag of a row of a shown scan after an operation (`STOR-14`).
fn change_tag(summary: &ScanSummary, child: &ChildSize) -> Option<&'static str> {
    if summary.stale.contains(&child.path) {
        Some("changed")
    } else if summary.remeasured.contains(&child.path) {
        Some("measured again")
    } else {
        None
    }
}

impl StorageScreen {
    /// The folder table below the folder chart.
    #[expect(clippy::too_many_lines, reason = "one build of the table")]
    pub(super) fn folder_table(
        &mut self,
        summary: &Arc<ScanSummary>,
        mono: &SharedString,
        window: &mut Window,
        cx: &mut Context<Self>,
        tokens: &'static Tokens,
    ) -> AnyElement {
        let filter_state: Entity<InputState> = if let Some(state) = &self.table.filter {
            state.clone()
        } else {
            let state: Entity<InputState> =
                cx.new(|cx| InputState::new(window, cx).placeholder("Filter by name"));
            self.table_watch.push(cx.subscribe_in(
                &state,
                window,
                |screen: &mut Self, _, event: &InputEvent, _, cx| {
                    if matches!(event, InputEvent::Change) {
                        screen.table.mark = 0;
                        cx.notify();
                    }
                },
            ));
            self.table.filter = Some(state.clone());
            state
        };
        let focus: FocusHandle = self
            .table
            .focus
            .get_or_insert_with(|| cx.focus_handle())
            .clone();
        let filter: String = filter_state.read(cx).value().to_string();
        let rows: Vec<usize> = table_rows(&summary.children, self.metric, self.table.sort, &filter);
        let total: u64 = summary.total(self.metric);
        let offset: Option<i32> = self
            .model
            .read(cx)
            .history
            .back()
            .and_then(|sample| sample.utc_offset);
        let count: usize = rows.len();
        let mark: usize = self.table.mark.min(count.saturating_sub(1));
        let focused: bool = focus.is_focused(window);

        let mut header = h_flex()
            .id("folder-table-header")
            .gap(tokens::SPACE_2)
            .px(tokens::SPACE_3);
        for column in TableColumn::ALL {
            let sorted: bool = self.table.sort.column == column;
            let arrow: &str = match (sorted, self.table.sort.descending) {
                (false, _) => "",
                (true, true) => " ↓",
                (true, false) => " ↑",
            };
            let label: String = format!("{}{arrow}", column.title());
            let accessible: String = if sorted {
                format!(
                    "{}, sorted {}. Press to reverse the order.",
                    column.title(),
                    column.order_text(self.table.sort.descending)
                )
            } else {
                format!("{}, press to sort by it", column.title())
            };
            let button = ActionButton::new(column.id(), label)
                .accessible_label(accessible)
                .variant(ButtonVariant::Quiet)
                .size(ButtonSize::Sm)
                .on_click(cx.listener(move |screen, _, _, cx| screen.sort_table(column, cx)));
            header = header.child(column_cell(column, button.into_any_element()));
        }

        let paths: Vec<PathBuf> = rows
            .iter()
            .filter_map(|&index| summary.children.get(index))
            .map(|child| child.path.clone())
            .collect();
        let openable: Vec<bool> = rows
            .iter()
            .filter_map(|&index| summary.children.get(index))
            .map(|child| child.is_directory && child.group.is_none())
            .collect();
        let this: Entity<Self> = cx.entity();
        let key_paths: Vec<PathBuf> = paths.clone();
        let key_open: Vec<bool> = openable.clone();
        let marked_paths: Vec<PathBuf> = paths.clone();
        let mark_this: Entity<Self> = this.clone();
        let file_this: Entity<Self> = this.clone();
        let marked_path: PathSource = Rc::new(move |cx| {
            let mark: usize = mark_this.read(cx).table.mark.min(count.saturating_sub(1));
            marked_paths.get(mark).cloned()
        });
        let marked_name: String = rows
            .get(mark)
            .and_then(|&index| summary.children.get(index))
            .map_or_else(String::new, |child| child.name.clone());
        let list = v_flex()
            .id("folder-table-rows")
            .role(Role::List)
            .test_support()
            .aria_label(if focused && count > 0 {
                format!(
                    "{count} rows. Marked: {marked_name}. The arrow keys, Home, and End move between them, Space shows the details of the marked row, Enter opens a marked folder, and Command-Y shows a marked file in Quick Look."
                )
            } else {
                format!(
                    "{count} rows. The arrow keys, Home, and End move between them, Space shows the details of the marked row, Enter opens a marked folder, and Command-Y shows a marked file in Quick Look."
                )
            })
            .track_focus(&focus)
            .relative()
            .child(crate::ui::focus::probe(&focus))
            // The rows scroll in an area of about ten rows, so the cards
            // below the chart stay in place.
            .max_h(px(ROWS_HEIGHT))
            .overflow_y_scroll()
            .rounded(tokens::INSET_RADIUS)
            .bg(to_hsla(tokens.inset_tint))
            .py(tokens::SPACE_1)
            .border_2()
            .border_color(Hsla::transparent_black())
            .focus_visible(move |style| style.border_color(to_hsla(tokens.brand)))
            .on_key_down(move |event, window, cx| {
                let key: &str = event.keystroke.key.as_str();
                let mark: usize = this.read(cx).table.mark.min(count.saturating_sub(1));
                match key {
                    "space" => {
                        let path: Option<PathBuf> = key_paths.get(mark).cloned();
                        this.update(cx, |screen, cx| {
                            screen.table.selected = path;
                            cx.notify();
                        });
                        cx.stop_propagation();
                    }
                    "enter" => {
                        if key_open.get(mark).copied().unwrap_or(false)
                            && let Some(path) = key_paths.get(mark).cloned()
                        {
                            this.update(cx, |screen, cx| screen.open_folder(path, cx));
                            cx.stop_propagation();
                        }
                    }
                    _ => {
                        if let Some(next) = list_mark_after(key, mark, count) {
                            this.update(cx, |screen, cx| {
                                screen.table.mark = next;
                                cx.notify();
                            });
                            cx.stop_propagation();
                        }
                    }
                }
                window.refresh();
            });
        let mut list = path_keys(list, marked_path);
        let marked_files: Vec<Option<PathBuf>> = rows
            .iter()
            .filter_map(|&index| summary.children.get(index))
            .map(|child| (!child.is_directory && child.group.is_none()).then(|| child.path.clone()))
            .collect();
        list = preview_keys(
            list,
            Rc::new(move |cx| {
                let mark: usize = file_this.read(cx).table.mark.min(count.saturating_sub(1));
                marked_files.get(mark).cloned().flatten()
            }),
        );
        if rows.is_empty() {
            list = list.child(
                div()
                    .px(tokens::SPACE_3)
                    .py(tokens::SPACE_1)
                    .text_size(tokens::TEXT_CAPTION)
                    .text_color(to_hsla(tokens.muted_foreground))
                    .child("No row has this name."),
            );
        }
        for (position, &index) in rows.iter().enumerate().take(MAX_SHOWN_ROWS) {
            let Some(child) = summary.children.get(index) else {
                continue;
            };
            let selected: bool =
                self.table.selected.as_ref() == Some(&child.path) && child.group.is_none();
            let marked: bool = focused && position == mark;
            let muted: bool = child.group.is_some() || summary.stale.contains(&child.path);
            let size: u64 = child.size(self.metric);
            let share: f32 = share_of(size, total);
            let tag: Option<&'static str> = change_tag(summary, child);
            let modified: String = child.modified.map_or_else(
                || UNAVAILABLE_TEXT.to_owned(),
                |time| date_text(time, offset),
            );
            let items: String = child.entries.map_or_else(
                || UNAVAILABLE_TEXT.to_owned(),
                |entries| entries.to_string(),
            );
            let category: String = child.category.map_or_else(
                || UNAVAILABLE_TEXT.to_owned(),
                |category| category.display_name().to_owned(),
            );
            let label: String = format!(
                "{}: {}, {:.0}% of the folder, {items} items, modified {modified}, category {category}{}",
                child.name,
                size_text(size),
                share * 100.0,
                tag.map_or_else(String::new, |tag| if tag == "changed" {
                    ". Changed by an operation; measuring again".to_owned()
                } else {
                    ". Measured again after an operation".to_owned()
                }),
            );
            let click_this: Entity<Self> = cx.entity();
            let click_focus: FocusHandle = focus.clone();
            let click_path: PathBuf = child.path.clone();
            let bar_color: Hsla = if child.group.is_some() {
                to_hsla(tokens.muted_foreground)
            } else {
                to_hsla(tokens.brand)
            };
            let text_color: Hsla = if muted {
                to_hsla(tokens.muted_foreground)
            } else {
                to_hsla(tokens.foreground)
            };
            let mut row = h_flex()
                .id(SharedString::from(format!("folder-table-row-{position}")))
                .role(Role::ListItem)
                .test_support()
                .aria_label(label)
                .gap(tokens::SPACE_2)
                .px(tokens::SPACE_3)
                .py(tokens::SPACE_1)
                .border_l_2()
                .border_color(if marked || selected {
                    to_hsla(tokens.brand)
                } else {
                    gpui_kit::transparent_black()
                })
                .text_color(text_color)
                .on_click(move |_, window, cx| {
                    let path: PathBuf = click_path.clone();
                    click_this.update(cx, |screen, cx| {
                        screen.table.mark = position;
                        screen.table.selected = Some(path);
                        cx.notify();
                    });
                    click_focus.focus(window, cx);
                });
            if marked || selected {
                row = row.bg(to_hsla(tokens.surface_raised));
            }
            let name = h_flex()
                .gap(tokens::SPACE_2)
                .min_w(px(0.0))
                .child(div().text_size(tokens::TEXT_BODY).child(child.name.clone()))
                .children(tag.map(|tag| {
                    div()
                        .font_family(mono.clone())
                        .text_size(tokens::TEXT_CAPTION)
                        .text_color(if tag == "changed" {
                            to_hsla(tokens.warning)
                        } else {
                            to_hsla(tokens.muted_foreground)
                        })
                        .child(tag)
                }));
            let size_cell = v_flex()
                .gap(tokens::SPACE_1)
                .child(
                    div()
                        .font_family(mono.clone())
                        .text_size(tokens::TEXT_DATA)
                        .child(size_text(size)),
                )
                .child(
                    div()
                        .w_full()
                        // design-lint: allow(the 4 px height of a share bar, DESIGN.md §5 "Folder table")
                        .h(px(4.0))
                        .rounded(tokens::INSET_RADIUS)
                        .bg(to_hsla(tokens.border))
                        .child(div().h_full().w(relative(share)).bg(bar_color)),
                );
            let mono_cell = |text: String| {
                div()
                    .font_family(mono.clone())
                    .text_size(tokens::TEXT_CAPTION)
                    .text_color(to_hsla(tokens.muted_foreground))
                    .child(text)
                    .into_any_element()
            };
            row = row
                .child(column_cell(TableColumn::Name, name.into_any_element()))
                .child(column_cell(TableColumn::Size, size_cell.into_any_element()))
                .child(column_cell(TableColumn::Items, mono_cell(items)))
                .child(column_cell(TableColumn::Modified, mono_cell(modified)))
                .child(column_cell(TableColumn::Category, mono_cell(category)));
            list = list.child(listed_menu(
                row,
                child.path.clone(),
                !child.is_directory && child.group.is_none(),
            ));
        }

        let all: usize = summary.children.len();
        let filter_line = h_flex()
            .gap(tokens::SPACE_3)
            .items_center()
            .child(
                div()
                    .id("folder-table-filter")
                    .test_support()
                    .aria_label("Filter the rows by name")
                    // design-lint: allow(the width of the name filter field)
                    .w(px(240.0))
                    .child(Input::new(&filter_state).small()),
            )
            .child(caption(
                "folder-table-count",
                if count > MAX_SHOWN_ROWS {
                    format!(
                        "{count} of {all} rows; the table shows the first {MAX_SHOWN_ROWS}, and the filter finds the others"
                    )
                } else {
                    format!("{count} of {all} rows")
                },
                tokens,
            ));
        let table = v_flex()
            .id("folder-table")
            .flex_1()
            .min_w(px(0.0))
            .gap(tokens::SPACE_2)
            .child(filter_line)
            .child(header)
            .child(list);
        let detail: Option<AnyElement> = self
            .table
            .selected
            .as_ref()
            .and_then(|path| {
                summary
                    .children
                    .iter()
                    .find(|child| &child.path == path && child.group.is_none())
            })
            .map(|child| self.detail_panel(summary, child, total, offset, mono, cx, tokens));
        h_flex()
            .id("folder-table-section")
            .items_start()
            .gap(tokens::SPACE_4)
            .child(table)
            .children(detail)
            .into_any_element()
    }

    /// The detail panel of the selected row.
    #[expect(clippy::too_many_arguments, reason = "the render state of one panel")]
    fn detail_panel(
        &self,
        summary: &ScanSummary,
        child: &ChildSize,
        total: u64,
        offset: Option<i32>,
        mono: &SharedString,
        cx: &mut Context<Self>,
        tokens: &'static Tokens,
    ) -> AnyElement {
        let facts: Vec<(&'static str, String)> = vec![
            ("Path", child.path.display().to_string()),
            ("Logical size", size_text(child.logical)),
            ("Allocated size", size_text(child.allocated)),
            (
                "Share of the folder",
                format!("{:.1}%", share_of(child.size(self.metric), total) * 100.0),
            ),
            (
                "Items",
                child.entries.map_or_else(
                    || UNAVAILABLE_TEXT.to_owned(),
                    |entries| entries.to_string(),
                ),
            ),
            (
                "Modified",
                child.modified.map_or_else(
                    || UNAVAILABLE_TEXT.to_owned(),
                    |time| date_text(time, offset),
                ),
            ),
            (
                "Category",
                child.category.map_or_else(
                    || UNAVAILABLE_TEXT.to_owned(),
                    |category| category.display_name().to_owned(),
                ),
            ),
            ("Source", source_text(summary, child)),
        ];
        let mut panel = v_flex()
            .id("folder-table-detail")
            .test_support()
            .aria_label(format!("Details of {}", child.name))
            // design-lint: allow(the width of the detail panel of the folder table)
            .w(px(300.0))
            .flex_shrink_0()
            .gap(tokens::SPACE_2)
            .p(tokens::SPACE_3)
            .rounded(tokens::INSET_RADIUS)
            .bg(to_hsla(tokens.inset_tint))
            .child(div().text_size(tokens::TEXT_BODY).child(child.name.clone()));
        for (label, value) in facts {
            panel = panel.child(
                h_flex()
                    .justify_between()
                    .gap(tokens::SPACE_3)
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_size(tokens::TEXT_DATA)
                            .text_color(to_hsla(tokens.muted_foreground))
                            .child(label),
                    )
                    .child(
                        div()
                            .min_w(px(0.0))
                            .font_family(mono.clone())
                            .text_size(tokens::TEXT_DATA)
                            .child(value),
                    ),
            );
        }
        let path: PathBuf = child.path.clone();
        let mut actions = h_flex().gap(tokens::SPACE_2).flex_wrap();
        if child.is_directory {
            let open_path: PathBuf = path.clone();
            actions = actions.child(
                ActionButton::new("folder-table-open", "Open folder")
                    .size(ButtonSize::Sm)
                    .on_click(cx.listener(move |screen, _, _, cx| {
                        screen.open_folder(open_path.clone(), cx);
                    })),
            );
        }
        let reveal: PathBuf = path.clone();
        let copy: PathBuf = path;
        actions = actions
            .child(
                ActionButton::new("folder-table-reveal", "Show in Finder")
                    .variant(ButtonVariant::Quiet)
                    .size(ButtonSize::Sm)
                    .on_click(move |_, window, cx| {
                        perform(RowAction::ShowInFinder, &reveal, window, cx);
                    }),
            )
            .child(
                ActionButton::new("folder-table-copy", "Copy path")
                    .variant(ButtonVariant::Quiet)
                    .size(ButtonSize::Sm)
                    .on_click(move |_, window, cx| {
                        perform(RowAction::CopyPath, &copy, window, cx);
                    }),
            );
        panel.child(actions).into_any_element()
    }

    /// Sorts the table by `column`, as a press of its header does.
    pub fn sort_table(&mut self, column: TableColumn, cx: &mut Context<Self>) {
        self.table.sort = self.table.sort.pressed(column);
        self.table.mark = 0;
        cx.notify();
    }

    /// Selects the row of `path`, whose detail panel then shows, as a click
    /// on the row does.
    pub fn select_table_row(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        self.table.selected = Some(path);
        cx.notify();
    }

    /// Opens the folder `path` of the table, from the index when it has
    /// the folder, else with a scan.
    pub fn open_folder(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        self.push(path, cx);
    }
}

/// A cell of one column, with the width of the column.
fn column_cell(column: TableColumn, content: AnyElement) -> AnyElement {
    let cell = div().min_w(px(0.0));
    match column {
        TableColumn::Name => cell.flex_1(),
        // design-lint: allow(the fixed width of the size and category columns of the folder table)
        TableColumn::Size | TableColumn::Category => cell.w(px(132.0)).flex_shrink_0(),
        // design-lint: allow(the fixed width of the item column of the folder table)
        TableColumn::Items => cell.w(px(88.0)).flex_shrink_0(),
        // design-lint: allow(the fixed width of the time column of the folder table)
        TableColumn::Modified => cell.w(px(112.0)).flex_shrink_0(),
    }
    .child(content)
    .into_any_element()
}

/// Whether a time is known, for a test.
#[cfg(test)]
fn known(time: Option<std::time::SystemTime>) -> bool {
    time.is_some()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::{Duration, SystemTime};

    use svalnir_core::storage::StorageCategory;

    use super::{TableColumn, TableSort, known, share_of, table_rows};
    use crate::data::model::{ChildGroup, ChildSize, SizeMetric};

    fn child(name: &str, allocated: u64, entries: Option<u64>, days: Option<u64>) -> ChildSize {
        ChildSize {
            name: name.to_owned(),
            path: PathBuf::from("/r").join(name),
            is_directory: true,
            logical: allocated * 2,
            allocated,
            entries,
            modified: days.map(|days| SystemTime::UNIX_EPOCH + Duration::from_secs(days * 86_400)),
            category: Some(if name.starts_with('B') {
                StorageCategory::Media
            } else {
                StorageCategory::Documents
            }),
            group: None,
        }
    }

    fn children() -> Vec<ChildSize> {
        let mut children = vec![
            child("alpha", 300, Some(5), Some(10)),
            child("Beta", 100, None, Some(30)),
            child("gamma", 200, Some(50), None),
        ];
        children.push(ChildSize {
            group: Some(ChildGroup::DirectFiles),
            ..child("Files in this folder (3)", 999, Some(3), None)
        });
        children
    }

    fn names(children: &[ChildSize], rows: &[usize]) -> Vec<String> {
        rows.iter()
            .map(|&index| children[index].name.clone())
            .collect()
    }

    #[test]
    fn the_default_sort_is_the_size_from_the_largest_with_the_groups_last() {
        let children = children();
        let rows = table_rows(&children, SizeMetric::Allocated, TableSort::default(), "");
        assert_eq!(
            names(&children, &rows),
            vec!["alpha", "gamma", "Beta", "Files in this folder (3)"]
        );
    }

    #[test]
    fn a_header_press_sorts_and_a_second_press_reverses() {
        let children = children();
        let by_name = TableSort::default().pressed(TableColumn::Name);
        assert!(!by_name.descending);
        assert_eq!(
            names(
                &children,
                &table_rows(&children, SizeMetric::Allocated, by_name, "")[..3]
            ),
            vec!["alpha", "Beta", "gamma"]
        );
        let reversed = by_name.pressed(TableColumn::Name);
        assert!(reversed.descending);
        assert_eq!(
            names(
                &children,
                &table_rows(&children, SizeMetric::Allocated, reversed, "")[..3]
            ),
            vec!["gamma", "Beta", "alpha"]
        );
        // The logical metric changes the size order.
        let logical = table_rows(&children, SizeMetric::Logical, TableSort::default(), "");
        assert_eq!(names(&children, &logical)[0], "alpha");
    }

    #[test]
    fn an_unknown_value_sorts_after_each_known_value_in_both_directions() {
        let children = children();
        let items = TableSort::default().pressed(TableColumn::Items);
        assert!(items.descending);
        assert_eq!(
            names(
                &children,
                &table_rows(&children, SizeMetric::Allocated, items, "")[..3]
            ),
            vec!["gamma", "alpha", "Beta"]
        );
        let ascending = items.pressed(TableColumn::Items);
        assert_eq!(
            names(
                &children,
                &table_rows(&children, SizeMetric::Allocated, ascending, "")[..3]
            ),
            vec!["alpha", "gamma", "Beta"]
        );
        let newest = TableSort::default().pressed(TableColumn::Modified);
        assert_eq!(
            names(
                &children,
                &table_rows(&children, SizeMetric::Allocated, newest, "")[..3]
            ),
            vec!["Beta", "alpha", "gamma"]
        );
        assert!(!known(children[2].modified));
        let category = TableSort::default().pressed(TableColumn::Category);
        assert_eq!(
            names(
                &children,
                &table_rows(&children, SizeMetric::Allocated, category, "")[..3]
            ),
            vec!["alpha", "gamma", "Beta"]
        );
    }

    #[test]
    fn the_filter_keeps_the_names_with_the_text_with_no_case_and_no_group() {
        let children = children();
        let rows = table_rows(
            &children,
            SizeMetric::Allocated,
            TableSort::default(),
            " BET ",
        );
        assert_eq!(names(&children, &rows), vec!["Beta"]);
        let none = table_rows(
            &children,
            SizeMetric::Allocated,
            TableSort::default(),
            "zzz",
        );
        assert_eq!(none, Vec::<usize>::new());
    }

    #[test]
    fn a_share_is_between_zero_and_one() {
        assert!((share_of(50, 200) - 0.25).abs() < f32::EPSILON);
        assert!(share_of(1, 0).abs() < f32::EPSILON);
        assert!((share_of(500, 200) - 1.0).abs() < f32::EPSILON);
    }
}
