use std::{collections::BTreeSet, path::PathBuf, sync::Arc};

use gpui_kit::{
    AnyElement, App, AppContext, AsyncApp, Context, Entity, IntoElement, ParentElement, Render,
    SharedString, Styled, Window,
    component::{
        ActiveTheme as _, WindowExt as _, checkbox::Checkbox, dialog::Dialog, h_flex, v_flex,
    },
};
use svalnir_agent::scan::{CancellationToken, ScanResult};
use svalnir_core::{action::Plan, file::LosslessPath, observation::Coverage};

use super::{ActionButton, AppModel, ButtonVariant, Tokens, format_bytes, tokens};
use crate::{
    actions::trash_review,
    screens::{common::body_line, controls::footer},
};

const PAGE: usize = 5;

struct Row {
    path: LosslessPath,
    label: String,
}

fn rows(scan: &ScanResult) -> Vec<Row> {
    let row = |path: &LosslessPath, bytes, kind: &str| {
        let (value, unit) = format_bytes(bytes);
        let label = path
            .to_path_buf()
            .file_name()
            .and_then(|name| LosslessPath::from_path(std::path::Path::new(name)).ok())
            .map_or_else(|| path.display_label(), |name| name.display_label());
        Row {
            path: path.clone(),
            label: format!("{label} · {kind} · {value} {unit}"),
        }
    };
    let folders = scan
        .largest_directories
        .iter()
        .filter(|item| item.coverage == Coverage::Complete)
        .map(|item| row(&item.path, item.allocated_bytes.get(), "Folder"));
    let files = scan
        .largest_files
        .iter()
        .map(|item| row(&item.path, item.allocated_bytes.get(), "File"));
    folders.chain(files).collect()
}

enum Phase {
    Reading,
    Choosing(Arc<ScanResult>),
    Preparing,
    Confirming(Arc<Plan>),
    Applying,
    Done(String),
}

struct Review {
    model: Entity<AppModel>,
    state: PathBuf,
    cancel: CancellationToken,
    phase: Phase,
    items: Vec<Row>,
    selected: BTreeSet<LosslessPath>,
    page: usize,
}

impl Drop for Review {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl Review {
    fn start(model: Entity<AppModel>, state: PathBuf, cx: &mut Context<Self>) -> Self {
        let cancel = CancellationToken::new();
        let token = cancel.clone();
        let directory = state.clone();
        cx.spawn(async move |this, cx: &mut AsyncApp| {
            let result = cx
                .background_spawn(async move {
                    trash_review::list(&directory, &token).map(|scan| (rows(&scan), Arc::new(scan)))
                })
                .await;
            let _gone = this.update(cx, |review, cx| {
                review.phase = match result {
                    Ok((items, scan)) => {
                        review.items = items;
                        Phase::Choosing(scan)
                    }
                    Err(error) => Phase::Done(error),
                };
                cx.notify();
            });
        })
        .detach();
        Self {
            model,
            state,
            cancel,
            phase: Phase::Reading,
            items: Vec::new(),
            selected: BTreeSet::new(),
            page: 0,
        }
    }

    fn prepare(&mut self, cx: &mut Context<Self>) {
        let Phase::Choosing(scan) = &self.phase else {
            return;
        };
        if self.selected.is_empty() {
            return;
        }
        let scan = Arc::clone(scan);
        let directory = self.state.clone();
        let selected = self.selected.clone();
        self.phase = Phase::Preparing;
        cx.notify();
        cx.spawn(async move |this, cx: &mut AsyncApp| {
            let result = cx
                .background_spawn(
                    async move { trash_review::prepare(&directory, &scan, &selected) },
                )
                .await;
            let _gone = this.update(cx, |review, cx| {
                review.phase = match result {
                    Ok(plan) => {
                        review
                            .items
                            .retain(|row| review.selected.contains(&row.path));
                        review.page = 0;
                        Phase::Confirming(Arc::new(plan))
                    }
                    Err(error) => Phase::Done(error),
                };
                cx.notify();
            });
        })
        .detach();
    }

    fn apply(&mut self, cx: &mut Context<Self>) {
        let Phase::Confirming(plan) = &self.phase else {
            return;
        };
        if self.has_next() || self.items.len() != plan.targets.len() {
            return;
        }
        let plan = Arc::clone(plan);
        let directory = self.state.clone();
        let model = self.model.clone();
        self.phase = Phase::Applying;
        cx.notify();
        cx.spawn(async move |this, cx: &mut AsyncApp| {
            let result = cx
                .background_spawn(async move { trash_review::apply(&directory, &plan) })
                .await;
            model.update(cx, AppModel::refresh_after_trash);
            let _gone = this.update(cx, |review, cx| {
                review.phase = Phase::Done(result.unwrap_or_else(|error| error));
                cx.notify();
            });
        })
        .detach();
    }

    fn has_next(&self) -> bool {
        self.page + PAGE < self.items.len()
    }

    fn row(&self, row: &Row, cx: &Context<Self>, tokens: &Tokens) -> AnyElement {
        let key = SharedString::from(format!("trash-entry-{}", row.path.display_label()));
        if matches!(self.phase, Phase::Confirming(_)) {
            return body_line(key, row.label.clone(), false, tokens);
        }
        let path = row.path.clone();
        Checkbox::new(key)
            .label(row.label.clone())
            .checked(self.selected.contains(&path))
            .on_click(cx.listener(move |review, checked: &bool, _, cx| {
                if !matches!(review.phase, Phase::Choosing(_)) {
                    return;
                }
                if *checked {
                    review.selected.insert(path.clone());
                } else {
                    review.selected.remove(&path);
                }
                cx.notify();
            }))
            .into_any_element()
    }

    fn pages(&self, cx: &Context<Self>) -> AnyElement {
        h_flex()
            .gap(tokens::SPACE_2)
            .child(
                ActionButton::new("trash-previous", "Previous")
                    .disabled(self.page == 0)
                    .on_click(cx.listener(|review, _, _, cx| {
                        review.page = review.page.saturating_sub(PAGE);
                        cx.notify();
                    })),
            )
            .child(
                ActionButton::new("trash-next", "Next")
                    .disabled(!self.has_next())
                    .on_click(cx.listener(|review, _, _, cx| {
                        if review.has_next() {
                            review.page += PAGE;
                            cx.notify();
                        }
                    })),
            )
            .into_any_element()
    }
}

impl Render for Review {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let tokens = Tokens::for_dark(cx.theme().is_dark());
        let mut buttons = vec![
            ActionButton::new(
                "trash-close",
                match self.phase {
                    Phase::Applying | Phase::Done(_) => "Close",
                    _ => "Cancel",
                },
            )
            .first_stop()
            .fit()
            .on_click(|_, window, cx| window.close_dialog(cx))
            .into_any_element(),
        ];
        let mut body = v_flex().gap(tokens::SPACE_3);
        let message = match &self.phase {
            Phase::Reading => "Reading local Trash…".to_owned(),
            Phase::Preparing => "Checking the selected items…".to_owned(),
            Phase::Applying => {
                "Deleting selected items. Close leaves the operation running. Check History for the result.".to_owned()
            }
            Phase::Done(text) => text.clone(),
            Phase::Choosing(_) if self.items.is_empty() => {
                "No files or folders are available for deletion in local Trash.".to_owned()
            }
            Phase::Choosing(_) => {
                buttons.push(ActionButton::new("trash-review-selection", "Review deletion…").fit()
                    .disabled(self.selected.is_empty())
                    .on_click(cx.listener(|review, _, _, cx|review.prepare(cx)))
                    .into_any_element());
                format!(
                    "{} of {} items selected. Sizes show allocated space. Incomplete folders and linked files are excluded.",
                    self.selected.len(), self.items.len()
                )
            }
            Phase::Confirming(plan) => {
                let expiry = crate::screens::common::until(trash_review::expires_at(plan),std::time::SystemTime::now());
                if let Some(left) = expiry {
                    buttons.push(ActionButton::new("trash-delete", "Delete permanently").variant(ButtonVariant::Danger).fit()
                        .disabled(self.has_next())
                        .on_click(cx.listener(|review, _, _, cx|review.apply(cx)))
                        .into_any_element());
                    format!(
                        "Permanently delete the selection from local Trash? This cannot be undone. Items selected: {}. The plan expires {left}.",
                        self.items.len()
                    )
                } else {
                    "This plan expired. Close this dialog and review Trash again.".to_owned()
                }
            }
        };
        body = body.child(body_line("trash-message", message, false, tokens));
        if matches!(self.phase, Phase::Choosing(_) | Phase::Confirming(_)) {
            for row in self.items.iter().skip(self.page).take(PAGE) {
                body = body.child(self.row(row, cx, tokens));
            }
            if self.items.len() > PAGE {
                body = body.child(self.pages(cx));
            }
        }
        body.child(footer(buttons))
    }
}

fn open(model: &Entity<AppModel>, state: PathBuf, window: &mut Window, cx: &mut App) {
    let review = cx.new(|cx| Review::start(model.clone(), state, cx));
    window.open_dialog(cx, move |dialog: Dialog, _, _| {
        dialog
            .title("Review local Trash")
            .overlay_closable(false)
            .close_button(false)
            .child(review.clone())
    });
}

pub(super) fn button(model: &Entity<AppModel>, cx: &App) -> Option<AnyElement> {
    let state = model
        .read(cx)
        .data_source()
        .trash_review_directory()?
        .to_path_buf();
    let model = model.clone();
    Some(
        h_flex()
            .child(
                ActionButton::new("review-local-trash", "Review Trash…")
                    .on_click(move |_, window, cx| open(&model, state.clone(), window, cx)),
            )
            .into_any_element(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        app::open_main_window,
        data::fixture::{FixtureScenario, FixtureSource},
    };
    use gpui_kit::{Bounds, Point, px, size, test::TestWindowExt as _};
    use svalnir_agent::{
        client::cleanup::review,
        scan::{ConsentGate, FullDiskAccess},
    };
    use svalnir_core::id::ScanId;

    #[gpui_kit::test]
    fn review_pages_and_cancel_do_not_confirm_a_deletion(cx: &mut gpui_kit::TestAppContext) {
        let directory = tempfile::tempdir().unwrap();
        let home = directory.path().canonicalize().unwrap();
        let root = home.join(".Trash");
        std::fs::create_dir(&root).unwrap();
        for index in 0..=PAGE {
            std::fs::write(root.join(format!("entry-{index}")), b"test").unwrap();
        }
        let gate = ConsentGate {
            home: LosslessPath::from_path(&home).unwrap(),
            full_disk_access: FullDiskAccess::Granted,
            left_out: Vec::new(),
        };
        let scan = review::list_trash(
            &gate,
            ScanId::new("review").unwrap(),
            &CancellationToken::new(),
        )
        .unwrap();
        let items = rows(&scan);
        assert_eq!(items.len(), PAGE + 1);
        cx.update(gpui_kit::init);
        let (handle, view) = cx.update(|cx| {
            open_main_window(
                Bounds::new(Point::default(), size(px(1120.0), px(920.0))),
                Arc::new(FixtureSource::new(FixtureScenario::Healthy)),
                None,
                cx,
            )
            .unwrap()
        });
        cx.run_until_parked();
        let review = cx
            .update_window(handle, |_, window, cx| {
                let model = view.read(cx).model().clone();
                let review = cx.new(|_| Review {
                    model,
                    state: home.join("state"),
                    cancel: CancellationToken::new(),
                    phase: Phase::Choosing(Arc::new(scan)),
                    items,
                    selected: BTreeSet::new(),
                    page: 0,
                });
                let content = review.clone();
                window.open_dialog(cx, move |dialog: Dialog, _, _| {
                    dialog.title("Review local Trash").child(content.clone())
                });
                review
            })
            .unwrap();
        cx.run_until_parked();
        cx.update_window(handle, |_, window, cx| {
            window.render_frame(cx);
            assert!(window.try_find("trash-delete".to_owned()).is_none());
            window.click("trash-next".to_owned(), cx);
        })
        .unwrap();
        cx.run_until_parked();
        cx.update_window(handle, |_, window, cx| {
            window.render_frame(cx);
            assert_eq!(review.read(cx).page, PAGE);
            assert_eq!(review.read(cx).selected.len(), 0);
            window.click("trash-close".to_owned(), cx);
        })
        .unwrap();
        cx.run_until_parked();
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), PAGE + 1);
        assert!(!home.join("state").exists());
    }
}
