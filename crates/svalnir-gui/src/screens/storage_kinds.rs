use super::{StorageScreen, caption, card, large_item_label, large_row, list_mark_after};
use crate::{
    data::model::{KindRow, LargeItem, ScanState, SizeMetric},
    theme::tokens::{self, Tokens, to_hsla},
    ui::{
        data_state::{UNAVAILABLE_TEXT, date_text, format_bytes},
        focus::Revealed,
        row_actions::{PathSource, listed_menu, path_keys, preview_keys},
        segmented::SegmentedControl,
        surface::ShellHeader,
    },
};
use gpui_kit::{
    AnyElement, Context, Entity, FocusHandle, Hsla, IntoElement, ParentElement, Role, SharedString,
    Styled, TestSupportExt as _, Window,
    component::{
        IconName, Sizable as _, h_flex,
        input::{Input, InputEvent, InputState},
        v_flex,
    },
    div,
    prelude::*,
};
use std::{
    path::{Path, PathBuf},
    rc::Rc,
    time::{Duration, SystemTime},
};

pub const KIND_ROWS: usize = 20;

pub const KIND_FOLDERS: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KindAge {
    #[default]
    Any,
    Month,
    Year,
}

impl KindAge {
    pub const ALL: [Self; 3] = [Self::Any, Self::Month, Self::Year];

    const fn id(self) -> &'static str {
        match self {
            Self::Any => "kinds-age-any",
            Self::Month => "kinds-age-month",
            Self::Year => "kinds-age-year",
        }
    }

    const fn title(self) -> &'static str {
        match self {
            Self::Any => "Any age",
            Self::Month => "Older than 30 days",
            Self::Year => "Older than a year",
        }
    }

    #[must_use]
    pub fn matches(self, modified: Option<SystemTime>, now: SystemTime) -> bool {
        let days: u64 = match self {
            Self::Any => return true,
            Self::Month => 30,
            Self::Year => 365,
        };
        modified.is_some_and(|time| {
            now.duration_since(time)
                .is_ok_and(|age| age > Duration::from_secs(days * 86_400))
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KindFilter {
    pub name: String,
    pub folder: Option<String>,
    pub age: KindAge,
}

#[must_use]
pub fn top_folder(path: &Path, home: &Path) -> Option<String> {
    let relative: &Path = path.strip_prefix(home).ok()?;
    let mut parts = relative.components();
    let first = parts.next()?;
    parts.next()?;
    Some(first.as_os_str().to_string_lossy().into_owned())
}

#[must_use]
pub fn folder_choices(rows: &[LargeItem], home: Option<&Path>) -> Vec<String> {
    let Some(home) = home else {
        return Vec::new();
    };
    let mut counts: Vec<(String, usize)> = Vec::new();
    for folder in rows.iter().filter_map(|row| top_folder(&row.path, home)) {
        match counts.iter_mut().find(|(name, _)| *name == folder) {
            Some((_, count)) => *count += 1,
            None => counts.push((folder, 1)),
        }
    }
    counts.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
    counts
        .into_iter()
        .take(KIND_FOLDERS)
        .map(|(name, _)| name)
        .collect()
}

#[must_use]
pub fn kind_rows(
    rows: &[LargeItem],
    filter: &KindFilter,
    home: Option<&Path>,
    metric: SizeMetric,
    now: SystemTime,
) -> Vec<LargeItem> {
    let name: String = filter.name.to_lowercase();
    let mut matched: Vec<LargeItem> = rows
        .iter()
        .filter(|row| row.name.to_lowercase().contains(&name))
        .filter(|row| {
            filter.folder.as_ref().is_none_or(|folder| {
                home.and_then(|home| top_folder(&row.path, home)).as_ref() == Some(folder)
            })
        })
        .filter(|row| filter.age.matches(row.modified, now))
        .cloned()
        .collect();
    matched.sort_by_key(|row| std::cmp::Reverse(row.size(metric)));
    matched
}

#[derive(Default)]
pub struct KindsState {
    kind: usize,
    folder: Option<String>,
    age: KindAge,
    mark: usize,
    filter: Option<Entity<InputState>>,
    focus: Option<FocusHandle>,
    watch: Vec<gpui_kit::Subscription>,
}

impl std::fmt::Debug for KindsState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KindsState")
            .field("kind", &self.kind)
            .field("folder", &self.folder)
            .field("age", &self.age)
            .field("mark", &self.mark)
            .finish_non_exhaustive()
    }
}

fn bytes_text(bytes: u64) -> String {
    let (value, unit) = format_bytes(bytes);
    format!("{value} {unit}")
}

impl StorageScreen {
    pub(super) fn kinds_card(
        &mut self,
        scan: &ScanState,
        mono: &SharedString,
        window: &mut Window,
        cx: &mut Context<Self>,
        tokens: &'static Tokens,
    ) -> AnyElement {
        let header: ShellHeader = ShellHeader::new(IconName::Folder, "Files by kind");
        let ScanState::Done(summary) = scan else {
            return card(
                header,
                caption(
                    "kinds-idle",
                    "Scan a folder to see its videos, images, audio, archives, installer images, and documents.",
                    tokens,
                ),
            );
        };
        let Some((kinds, row)) = summary.kinds.as_deref().and_then(|kinds| {
            kinds
                .get(self.kinds.kind.min(kinds.len().saturating_sub(1)))
                .map(|row| (kinds, row))
        }) else {
            return card(
                header,
                caption(
                    "kinds-unavailable",
                    "This result has no totals by kind: the scan did not count them, or the folder is open from the index of a scan. Rescan the folder to count them.",
                    tokens,
                ),
            );
        };
        let filter_state: Entity<InputState> = if let Some(state) = &self.kinds.filter {
            state.clone()
        } else {
            let state: Entity<InputState> =
                cx.new(|cx| InputState::new(window, cx).placeholder("Filter by name"));
            self.kinds.watch.push(cx.subscribe_in(
                &state,
                window,
                |screen: &mut Self, _, event: &InputEvent, _, cx| {
                    if matches!(event, InputEvent::Change) {
                        screen.kinds.mark = 0;
                        cx.notify();
                    }
                },
            ));
            self.kinds.filter = Some(state.clone());
            state
        };
        let home: Option<PathBuf> = self.model.read(cx).default_scan_root();
        let folders: Vec<String> = folder_choices(&row.largest, home.as_deref());
        if self
            .kinds
            .folder
            .as_ref()
            .is_some_and(|folder| !folders.contains(folder))
        {
            self.kinds.folder = None;
        }
        let filter = KindFilter {
            name: filter_state.read(cx).value().to_string(),
            folder: self.kinds.folder.clone(),
            age: self.kinds.age,
        };
        let rows: Vec<LargeItem> = kind_rows(
            &row.largest,
            &filter,
            home.as_deref(),
            self.metric,
            SystemTime::now(),
        );
        let body = v_flex()
            .gap(tokens::SPACE_3)
            .child(self.kind_control(kinds, cx))
            .child(totals_line(row, mono))
            .child(
                h_flex()
                    .gap(tokens::SPACE_3)
                    .flex_wrap()
                    .child(
                        div()
                            .id("kinds-filter")
                            .test_support()
                            .aria_label("Filter the files by name")
                            .w_64()
                            .child(Revealed::new(
                                "kinds-filter-input",
                                Input::new(&filter_state).small(),
                            )),
                    )
                    .child(self.folder_control(&folders, cx))
                    .child(self.age_control(cx)),
            )
            .child(caption(
                "kinds-caption",
                format!(
                    "{} of the largest files of this kind that the scan kept, largest first; {} more files of this kind are not kept. The filters act on the kept files.",
                    self.metric.caption(),
                    row.omitted
                ),
                tokens,
            ))
            .child(self.kinds_list(&rows, mono, window, cx, tokens));
        card(header, body)
    }

    fn kind_control(&self, kinds: &[KindRow], cx: &mut Context<Self>) -> AnyElement {
        let options: Vec<(SharedString, SharedString)> = kinds
            .iter()
            .map(|row| {
                (
                    SharedString::from(format!("kinds-kind-{}", row.kind.id())),
                    SharedString::from(row.kind.display_name()),
                )
            })
            .collect();
        let this: Entity<Self> = cx.entity();
        SegmentedControl::new("kinds-kind", "Kind", options, self.kinds.kind)
            .on_change(move |index, _, cx| {
                this.update(cx, |screen, cx| {
                    screen.kinds.kind = index;
                    screen.kinds.folder = None;
                    screen.kinds.mark = 0;
                    cx.notify();
                });
            })
            .into_any_element()
    }

    fn folder_control(&self, folders: &[String], cx: &mut Context<Self>) -> AnyElement {
        let mut options: Vec<(SharedString, SharedString)> =
            vec![("kinds-folder-all".into(), "All folders".into())];
        options.extend(folders.iter().enumerate().map(|(index, folder)| {
            (
                SharedString::from(format!("kinds-folder-{index}")),
                SharedString::from(folder.clone()),
            )
        }));
        let active: usize = self
            .kinds
            .folder
            .as_ref()
            .and_then(|folder| folders.iter().position(|item| item == folder))
            .map_or(0, |index| index + 1);
        let choices: Vec<String> = folders.to_vec();
        let this: Entity<Self> = cx.entity();
        SegmentedControl::new("kinds-folder", "Folder", options, active)
            .on_change(move |index, _, cx| {
                let folder: Option<String> = index
                    .checked_sub(1)
                    .and_then(|index| choices.get(index).cloned());
                this.update(cx, |screen, cx| {
                    screen.kinds.folder = folder;
                    screen.kinds.mark = 0;
                    cx.notify();
                });
            })
            .into_any_element()
    }

    fn age_control(&self, cx: &mut Context<Self>) -> AnyElement {
        let options: Vec<(SharedString, SharedString)> = KindAge::ALL
            .iter()
            .map(|age| (age.id().into(), age.title().into()))
            .collect();
        let active: usize = KindAge::ALL
            .iter()
            .position(|age| *age == self.kinds.age)
            .unwrap_or(0);
        let this: Entity<Self> = cx.entity();
        SegmentedControl::new("kinds-age", "Age", options, active)
            .on_change(move |index, _, cx| {
                this.update(cx, |screen, cx| {
                    screen.kinds.age = KindAge::ALL.get(index).copied().unwrap_or_default();
                    screen.kinds.mark = 0;
                    cx.notify();
                });
            })
            .into_any_element()
    }

    fn kinds_list(
        &mut self,
        rows: &[LargeItem],
        mono: &SharedString,
        window: &Window,
        cx: &mut Context<Self>,
        tokens: &'static Tokens,
    ) -> AnyElement {
        if rows.is_empty() {
            return caption(
                "kinds-empty",
                "No kept file of this kind matches the filters.",
                tokens,
            );
        }
        let focus: FocusHandle = self
            .kinds
            .focus
            .get_or_insert_with(|| cx.focus_handle().tab_stop(true))
            .clone();
        let focused: bool = focus.is_focused(window);
        let count: usize = rows.len().min(KIND_ROWS);
        let mark: usize = self.kinds.mark.min(count - 1);
        let offset: Option<i32> = self
            .model
            .read(cx)
            .history
            .back()
            .and_then(|sample| sample.utc_offset);
        let this: Entity<Self> = cx.entity();
        let paths: Vec<PathBuf> = rows
            .iter()
            .take(count)
            .map(|row| row.path.clone())
            .collect();
        let mark_this: Entity<Self> = this.clone();
        let marked_path: PathSource = Rc::new(move |cx| {
            let mark: usize = mark_this.read(cx).kinds.mark.min(count - 1);
            paths.get(mark).cloned()
        });
        let more: usize = rows.len() - count;
        let list = v_flex()
            .id("kinds-rows")
            .role(Role::List)
            .test_support()
            .aria_label(format!(
                "{count} files{}. The arrow keys, Home, and End move between them, Option-Command-R shows the marked file in Finder, Option-Command-C copies its path, and Command-Y shows it in Quick Look.",
                if focused {
                    format!(". Marked: {}", rows[mark].name)
                } else {
                    String::new()
                }
            ))
            .track_focus(&focus)
            .relative()
            .child(crate::ui::focus::probe(&focus))
            .rounded(tokens::INSET_RADIUS)
            .bg(to_hsla(tokens.inset_tint))
            .py(tokens::SPACE_1)
            .border_2()
            .border_color(Hsla::transparent_black())
            .focus_visible(move |style| style.border_color(to_hsla(tokens.brand)))
            .on_key_down(move |event, window, cx| {
                let key: &str = event.keystroke.key.as_str();
                this.update(cx, |screen, cx| {
                    if let Some(next) = list_mark_after(key, screen.kinds.mark, count) {
                        screen.kinds.mark = next;
                        cx.stop_propagation();
                        cx.notify();
                    }
                });
                window.refresh();
            });
        let mut list = preview_keys(path_keys(list, Rc::clone(&marked_path)), marked_path);
        for (index, item) in rows.iter().take(count).enumerate() {
            list = list.child(self.kind_row(
                index,
                item,
                focused && index == mark,
                &focus,
                offset,
                mono,
                cx,
                tokens,
            ));
        }
        v_flex()
            .gap(tokens::SPACE_2)
            .child(list)
            .children((more > 0).then(|| {
                caption(
                    "kinds-more",
                    format!("{more} more kept files match. Narrow the filters to see them."),
                    tokens,
                )
            }))
            .into_any_element()
    }

    #[expect(clippy::too_many_arguments, reason = "the render state of one row")]
    fn kind_row(
        &self,
        index: usize,
        item: &LargeItem,
        marked: bool,
        focus: &FocusHandle,
        offset: Option<i32>,
        mono: &SharedString,
        cx: &mut Context<Self>,
        tokens: &Tokens,
    ) -> AnyElement {
        let (size, unit) = format_bytes(item.size(self.metric));
        let modified: String = item.modified.map_or_else(
            || UNAVAILABLE_TEXT.to_owned(),
            |time| date_text(time, offset),
        );
        let click_this: Entity<Self> = cx.entity();
        let click_focus: FocusHandle = focus.clone();
        let mut row = h_flex()
            .id(SharedString::from(format!("kinds-row-{index}")))
            .role(Role::ListItem)
            .test_support()
            .aria_label(large_item_label(item, self.metric, offset))
            .gap(tokens::SPACE_3)
            .px(tokens::SPACE_3)
            .py(tokens::SPACE_1)
            .border_l_2()
            .border_color(if marked {
                to_hsla(tokens.brand)
            } else {
                gpui_kit::transparent_black()
            })
            .on_click(move |_, window, cx| {
                click_this.update(cx, |screen, cx| {
                    screen.kinds.mark = index;
                    cx.notify();
                });
                click_focus.focus(window, cx);
            });
        if marked {
            row = row.bg(to_hsla(tokens.surface_raised));
        }
        large_row(
            listed_menu(row, item.path.clone(), true),
            item,
            &size,
            unit,
            modified,
            mono,
            tokens,
        )
    }
}

fn totals_line(row: &KindRow, mono: &SharedString) -> AnyElement {
    let text: String = format!(
        "{}: {} files · {} allocated · {} logical",
        row.kind.display_name(),
        row.files,
        bytes_text(row.allocated),
        bytes_text(row.logical)
    );
    div()
        .id("kinds-totals")
        .test_support()
        .aria_label(text.clone())
        .font_family(mono.clone())
        .text_size(tokens::TEXT_DATA)
        .child(text)
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use super::{KindAge, KindFilter, folder_choices, kind_rows, top_folder};
    use crate::data::model::{LargeItem, SizeMetric};
    use std::{
        path::{Path, PathBuf},
        time::{Duration, SystemTime},
    };

    const DAY: u64 = 86_400;

    fn item(path: &str, allocated: u64, days: Option<u64>, now: SystemTime) -> LargeItem {
        let path: PathBuf = PathBuf::from(path);
        LargeItem {
            name: path.file_name().unwrap().to_string_lossy().into_owned(),
            parent: path.parent().unwrap().display().to_string(),
            path,
            logical: allocated / 2,
            allocated,
            modified: days.map(|days| now - Duration::from_secs(days * DAY)),
            kind: Some("video"),
            label: None,
        }
    }

    fn names(rows: &[LargeItem]) -> Vec<&str> {
        rows.iter().map(|row| row.name.as_str()).collect()
    }

    #[test]
    fn the_filters_select_by_name_folder_and_age() {
        let now: SystemTime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000 * DAY);
        let home: &Path = Path::new("/Users/a");
        let rows: Vec<LargeItem> = vec![
            item("/Users/a/Movies/Trip.mov", 300, Some(400), now),
            item("/Users/a/Movies/clip.mp4", 100, Some(2), now),
            item("/Users/a/Desktop/talk.MOV", 200, Some(40), now),
            item("/Users/a/loose.mp4", 50, None, now),
            item("/Volumes/x/other.mp4", 400, Some(800), now),
        ];
        let all =
            |filter: KindFilter| kind_rows(&rows, &filter, Some(home), SizeMetric::Allocated, now);
        assert_eq!(
            names(&all(KindFilter::default())),
            ["other.mp4", "Trip.mov", "talk.MOV", "clip.mp4", "loose.mp4"]
        );
        assert_eq!(
            names(&all(KindFilter {
                name: "MOV".to_owned(),
                ..KindFilter::default()
            })),
            ["Trip.mov", "talk.MOV"]
        );
        assert_eq!(
            names(&all(KindFilter {
                folder: Some("Movies".to_owned()),
                ..KindFilter::default()
            })),
            ["Trip.mov", "clip.mp4"]
        );
        assert_eq!(
            names(&all(KindFilter {
                age: KindAge::Month,
                ..KindFilter::default()
            })),
            ["other.mp4", "Trip.mov", "talk.MOV"]
        );
        assert_eq!(
            names(&all(KindFilter {
                name: "t".to_owned(),
                folder: Some("Movies".to_owned()),
                age: KindAge::Year,
            })),
            ["Trip.mov"]
        );
        let logical = kind_rows(
            &rows,
            &KindFilter::default(),
            Some(home),
            SizeMetric::Logical,
            now,
        );
        assert_eq!(logical[0].name, "other.mp4");
    }

    #[test]
    fn the_folder_choices_are_the_first_folders_below_home() {
        let now: SystemTime = SystemTime::UNIX_EPOCH + Duration::from_secs(10 * DAY);
        let home: &Path = Path::new("/Users/a");
        assert_eq!(
            top_folder(Path::new("/Users/a/Movies/x/y.mp4"), home).as_deref(),
            Some("Movies")
        );
        assert_eq!(top_folder(Path::new("/Users/a/y.mp4"), home), None);
        assert_eq!(top_folder(Path::new("/Users/ab/M/y.mp4"), home), None);
        let mut rows: Vec<LargeItem> = (0..8)
            .map(|index| item(&format!("/Users/a/F{index}/x.mp4"), 1, None, now))
            .collect();
        rows.push(item("/Users/a/F7/y.mp4", 1, None, now));
        let choices: Vec<String> = folder_choices(&rows, Some(home));
        assert_eq!(choices, ["F7", "F0", "F1", "F2", "F3", "F4"]);
        assert_eq!(folder_choices(&rows, None), Vec::<String>::new());
    }

    #[test]
    fn a_file_with_no_time_matches_only_any_age() {
        let now: SystemTime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000 * DAY);
        assert!(KindAge::Any.matches(None, now));
        assert!(!KindAge::Month.matches(None, now));
        assert!(!KindAge::Year.matches(Some(now - Duration::from_secs(300 * DAY)), now));
        assert!(KindAge::Year.matches(Some(now - Duration::from_secs(400 * DAY)), now));
        assert!(!KindAge::Month.matches(Some(now + Duration::from_secs(DAY)), now));
    }
}
