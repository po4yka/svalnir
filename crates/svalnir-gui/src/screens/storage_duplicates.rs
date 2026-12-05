use crate::{
    actions::{
        ActionState, Slot,
        cleanup::{DUPLICATES_PLAN, TrashSelection, TrashSource},
    },
    data::{
        DataSource,
        duplicates::{DuplicateProgress, DuplicateReview, GroupView, MarkRefusal},
        model::ScanState,
        store::{AppModel, PROGRESS_TICK, ScanGate, scan_allowed},
    },
    theme::tokens::{self, Tokens, to_hsla},
    ui::{
        action_button::{ActionButton, ButtonVariant},
        action_status::action_status,
        data_state::format_bytes,
        pill::{StatusPill, Tone},
        surface::{Inset, Panel, Shell, ShellHeader},
    },
};
use gpui_kit::{
    AnyElement, AsyncApp, Context, Entity, IntoElement, ParentElement, Render, SharedString,
    Styled, Task, TestSupportExt as _, Window,
    component::{ActiveTheme as _, Disableable as _, IconName, checkbox::Checkbox, h_flex, v_flex},
    div,
    prelude::*,
};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::Instant,
};
use svalnir_agent::scan::CancellationToken;
use svalnir_core::duplicate::DuplicateCompletion;

pub const MAX_GROUPS: usize = 50;

pub const MAX_COPIES: usize = 20;

const MAX_PATH_CHARS: usize = 72;

#[derive(Debug)]
pub enum Detection {
    Idle,
    Running {
        root: PathBuf,
        progress: Option<DuplicateProgress>,
        started: Instant,
        cancel: CancellationToken,
    },
    Done(DuplicateReview),
    Failed {
        root: PathBuf,
        reason: String,
    },
}

pub struct DuplicatesCard {
    model: Entity<AppModel>,
    folder: Option<PathBuf>,
    pub detection: Detection,
    problem: Option<String>,
    job: Option<Task<()>>,
    ticker: Option<Task<()>>,
}

impl std::fmt::Debug for DuplicatesCard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DuplicatesCard")
            .field("folder", &self.folder)
            .field("detection", &self.detection)
            .finish_non_exhaustive()
    }
}

fn caption(
    id: impl Into<SharedString>,
    text: impl Into<SharedString>,
    tokens: &Tokens,
) -> AnyElement {
    let text: SharedString = text.into();
    div()
        .id(id.into())
        .test_support()
        .aria_label(text.clone())
        .text_size(tokens::TEXT_CAPTION)
        .text_color(to_hsla(tokens.muted_foreground))
        .child(text)
        .into_any_element()
}

fn bytes_text(bytes: u64) -> String {
    let (value, unit) = format_bytes(bytes);
    format!("{value} {unit}")
}

#[must_use]
pub fn reclaim_text(group: &GroupView) -> String {
    match &group.reclaim {
        Ok(bytes) => format!("{} returns", bytes_text(*bytes)),
        Err(cause) => format!("— returns: unavailable ({cause})"),
    }
}

fn groups(count: u64) -> String {
    if count == 1 {
        "1 group".to_owned()
    } else {
        format!("{count} groups")
    }
}

#[must_use]
pub fn summary_text(review: &DuplicateReview) -> String {
    let mut text: String = format!(
        "{} files examined in {}: {} of identical files. A removal of each copy but one returns {} (private allocated size)",
        review.files_examined,
        review.root.display(),
        groups(u64::try_from(review.groups.len()).unwrap_or(u64::MAX)),
        bytes_text(review.reclaim_total),
    );
    if review.reclaim_unavailable > 0 {
        text = format!(
            "{text}, and an unknown size for {}",
            groups(review.reclaim_unavailable)
        );
    }
    text.push('.');
    if review.groups_omitted > 0 {
        text = format!(
            "{text} {} more are not in the result: a bound of the detection, or a file that changed.",
            groups(review.groups_omitted)
        );
    }
    match review.completion {
        DuplicateCompletion::Complete => {}
        DuplicateCompletion::Cancelled => {
            text.push_str(" The detection was cancelled, so the result is a part.");
        }
        DuplicateCompletion::Partial => {
            text.push_str(" Some folders were not read, so the result is a part.");
        }
        DuplicateCompletion::LimitReached | DuplicateCompletion::DeadlineReached => {
            text.push_str(" The detection stopped at a bound, so the result is a part.");
        }
    }
    text
}

#[must_use]
pub fn progress_text(progress: Option<&DuplicateProgress>, seconds: u64) -> String {
    match progress {
        None => format!("Starting the detection, {seconds} s."),
        Some(progress) => match progress.files {
            Some(files) => format!(
                "{}: {} of {files} files, {seconds} s.",
                progress.stage_name(),
                progress.done
            ),
            None => format!(
                "{}: {} files, {seconds} s.",
                progress.stage_name(),
                progress.done
            ),
        },
    }
}

#[must_use]
pub fn plan_off(review: &DuplicateReview) -> Option<String> {
    if review.marked().is_empty() {
        return Some("Mark one or more copies.".to_owned());
    }
    if review.result_id.is_none() {
        return Some(format!(
            "The result is not saved, so a plan cannot name it: {}.",
            review
                .save_problem
                .as_deref()
                .unwrap_or("no reason is known")
        ));
    }
    None
}

impl DuplicatesCard {
    pub fn new(model: Entity<AppModel>, cx: &mut Context<Self>) -> Self {
        cx.observe(&model, |_, _, cx| cx.notify()).detach();
        Self {
            model,
            folder: None,
            detection: Detection::Idle,
            problem: None,
            job: None,
            ticker: None,
        }
    }

    #[must_use]
    pub fn folder(&self, cx: &gpui_kit::App) -> Option<PathBuf> {
        if let Some(folder) = &self.folder {
            return Some(folder.clone());
        }
        let model: &AppModel = self.model.read(cx);
        match &model.scan {
            ScanState::Done(summary) => Some(summary.root.clone()),
            ScanState::Running { root, .. } | ScanState::Failed { root, .. } => Some(root.clone()),
            ScanState::Idle => model.default_scan_root(),
        }
    }

    pub fn start(&mut self, root: PathBuf, cx: &mut Context<Self>) {
        if matches!(self.detection, Detection::Running { .. }) {
            return;
        }
        match scan_allowed(&self.model.read(cx).host) {
            ScanGate::Start => {}
            ScanGate::Wait => {
                self.detection = Detection::Failed {
                    root,
                    reason: "The first reading of the host is not here yet. Try again in a moment."
                        .to_owned(),
                };
                cx.notify();
                return;
            }
            ScanGate::Refuse(reason) => {
                self.detection = Detection::Failed {
                    root,
                    reason: reason.to_owned(),
                };
                cx.notify();
                return;
            }
        }
        let cancel: CancellationToken = CancellationToken::new();
        self.detection = Detection::Running {
            root: root.clone(),
            progress: None,
            started: Instant::now(),
            cancel: cancel.clone(),
        };
        let source: Arc<dyn DataSource> = self.model.read(cx).data_source();
        let slot: Arc<Mutex<Option<DuplicateProgress>>> = Arc::new(Mutex::new(None));
        let worker_slot: Arc<Mutex<Option<DuplicateProgress>>> = Arc::clone(&slot);
        let job_root: PathBuf = root.clone();
        let job = cx.background_spawn(async move {
            let publish = |progress: DuplicateProgress| {
                *worker_slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(progress);
            };
            source.duplicates(&job_root, &cancel, &publish)
        });
        self.job = Some(cx.spawn(async move |this, cx: &mut AsyncApp| {
            let result = job.await;
            let _gone = this.update(cx, |card, cx| {
                card.ticker = None;
                card.detection = match result {
                    Ok(review) => Detection::Done(review),
                    Err(reason) => Detection::Failed { root, reason },
                };
                cx.notify();
            });
        }));
        self.ticker = Some(cx.spawn(async move |this, cx: &mut AsyncApp| {
            loop {
                cx.background_executor().timer(PROGRESS_TICK).await;
                let latest: Option<DuplicateProgress> =
                    slot.lock().unwrap_or_else(PoisonError::into_inner).take();
                let alive: bool = this
                    .update(cx, |card, cx| {
                        if let Detection::Running { progress, .. } = &mut card.detection {
                            if latest.is_some() {
                                *progress = latest;
                            }
                            cx.notify();
                            true
                        } else {
                            false
                        }
                    })
                    .unwrap_or(false);
                if !alive {
                    break;
                }
            }
        }));
        cx.notify();
    }

    pub fn cancel(&mut self) {
        if let Detection::Running { cancel, .. } = &self.detection {
            cancel.cancel();
        }
    }

    pub fn choose_folder(&mut self, cx: &mut Context<Self>) {
        let answer = cx.prompt_for_paths(gpui_kit::PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("Find duplicates".into()),
        });
        cx.spawn(async move |this, cx: &mut AsyncApp| {
            let chosen: Result<Option<PathBuf>, String> = match answer.await {
                Ok(Ok(paths)) => Ok(paths.and_then(|paths| paths.into_iter().next())),
                Ok(Err(error)) => Err(format!("The folder dialog failed: {error}.")),
                Err(_) => Ok(None),
            };
            let _gone = this.update(cx, |card, cx| match chosen {
                Ok(Some(path)) => {
                    card.problem = None;
                    card.folder = Some(path.clone());
                    card.start(path, cx);
                }
                Ok(None) => {}
                Err(problem) => {
                    card.problem = Some(problem);
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub fn toggle(&mut self, path: &Path, cx: &mut Context<Self>) {
        if let Detection::Done(review) = &mut self.detection
            && review.toggle(path).is_ok()
        {
            cx.notify();
        }
    }

    pub fn mark_all_but_suggested(&mut self, cx: &mut Context<Self>) {
        if let Detection::Done(review) = &mut self.detection {
            review.mark_all_but_suggested();
            cx.notify();
        }
    }

    fn clear_marks(&mut self, cx: &mut Context<Self>) {
        if let Detection::Done(review) = &mut self.detection {
            review.clear_marks();
            cx.notify();
        }
    }

    fn copy_row(
        review: &DuplicateReview,
        group: &GroupView,
        index: usize,
        id: &str,
        mono: &SharedString,
        cx: &mut Context<Self>,
        tokens: &Tokens,
    ) -> AnyElement {
        let copy = &group.copies[index];
        let marked: bool = review.is_marked(&copy.path);
        let refusal: Option<MarkRefusal> = review.mark_refusal(&copy.path);
        let shown: String =
            super::middle_ellipsis(&copy.path.display().to_string(), MAX_PATH_CHARS);
        let path: PathBuf = copy.path.clone();
        let label: String = format!(
            "{}{}",
            if marked {
                "Marked for the Trash plan: "
            } else {
                ""
            },
            copy.path.display()
        );
        let note: Option<&'static str> = match refusal {
            Some(MarkRefusal::LastCopy) => Some("Kept: each group keeps one copy"),
            Some(MarkRefusal::Excluded) => Some("Excluded path"),
            Some(MarkRefusal::NotACopy) | None => None,
        };
        h_flex()
            .gap(tokens::SPACE_2)
            .items_center()
            .child(crate::ui::focus::Revealed::new(
                format!("{id}-box"),
                Checkbox::new(SharedString::from(format!("{id}-box")))
                    .checked(marked)
                    .disabled(refusal.is_some())
                    .on_click(cx.listener(move |card, _, _, cx| card.toggle(&path, cx))),
            ))
            .child(
                div()
                    .id(SharedString::from(id.to_owned()))
                    .test_support()
                    .aria_label(label)
                    .flex_1()
                    .font_family(mono.clone())
                    .text_size(tokens::TEXT_DATA)
                    .child(shown),
            )
            .children((index == group.keep).then(|| {
                StatusPill::new("Suggested to keep", Tone::Brand)
                    .id(format!("{id}-keep"))
                    .into_any_element()
            }))
            .children(note.map(|note| {
                div()
                    .text_size(tokens::TEXT_CAPTION)
                    .text_color(to_hsla(tokens.muted_foreground))
                    .child(note)
                    .into_any_element()
            }))
            .into_any_element()
    }

    fn group_inset(
        review: &DuplicateReview,
        number: usize,
        mono: &SharedString,
        cx: &mut Context<Self>,
        tokens: &Tokens,
    ) -> AnyElement {
        let group: &GroupView = &review.groups[number];
        let count: u64 = u64::try_from(group.copies.len())
            .unwrap_or(u64::MAX)
            .saturating_add(group.copies_omitted);
        let mut rows = v_flex().gap(tokens::SPACE_2).child(
            h_flex()
                .gap(tokens::SPACE_2)
                .items_center()
                .child(
                    div()
                        .id(SharedString::from(format!("duplicate-group-{number}")))
                        .test_support()
                        .aria_label(format!(
                            "{count} copies of {} each, {}",
                            bytes_text(group.logical_bytes),
                            reclaim_text(group)
                        ))
                        .flex_1()
                        .text_size(tokens::TEXT_BODY)
                        .child(format!(
                            "{count} copies of {} each",
                            bytes_text(group.logical_bytes)
                        )),
                )
                .children(group.clones.then(|| {
                    StatusPill::new("Clones", Tone::Neutral)
                        .id(format!("duplicate-group-{number}-clones"))
                        .into_any_element()
                }))
                .child(
                    div()
                        .font_family(mono.clone())
                        .text_size(tokens::TEXT_DATA)
                        .child(reclaim_text(group)),
                ),
        );
        for index in 0..group.copies.len().min(MAX_COPIES) {
            rows = rows.child(Self::copy_row(
                review,
                group,
                index,
                &format!("duplicate-copy-{number}-{index}"),
                mono,
                cx,
                tokens,
            ));
        }
        let hidden: u64 = u64::try_from(group.copies.len().saturating_sub(MAX_COPIES))
            .unwrap_or(u64::MAX)
            .saturating_add(group.copies_omitted);
        if hidden > 0 {
            rows = rows.child(caption(
                format!("duplicate-hidden-{number}"),
                format!("{hidden} more copies of this group are not shown."),
                tokens,
            ));
        }
        Inset::new().child(rows).into_any_element()
    }

    fn result_body(
        &self,
        review: &DuplicateReview,
        mono: &SharedString,
        cx: &mut Context<Self>,
        tokens: &Tokens,
    ) -> AnyElement {
        let mut body = v_flex().gap(tokens::SPACE_3).child(caption(
            "duplicates-summary",
            summary_text(review),
            tokens,
        ));
        if review.groups.is_empty() {
            return body
                .child(caption(
                    "duplicates-none",
                    "No two files of at least 1 MiB have the same content.",
                    tokens,
                ))
                .into_any_element();
        }
        body = body.child(
            h_flex()
                .gap(tokens::SPACE_2)
                .child(
                    ActionButton::new("duplicates-mark-all", "Mark all but the suggested copies")
                        .variant(ButtonVariant::Quiet)
                        .on_click(cx.listener(|card, _, _, cx| card.mark_all_but_suggested(cx))),
                )
                .child(
                    ActionButton::new("duplicates-clear", "Clear marks")
                        .variant(ButtonVariant::Quiet)
                        .on_click(cx.listener(|card, _, _, cx| card.clear_marks(cx))),
                ),
        );
        for number in 0..review.groups.len().min(MAX_GROUPS) {
            body = body.child(Self::group_inset(review, number, mono, cx, tokens));
        }
        if review.groups.len() > MAX_GROUPS {
            body = body.child(caption(
                "duplicates-hidden",
                format!(
                    "{} more groups are not shown; they are the groups with the smallest figures.",
                    review.groups.len() - MAX_GROUPS
                ),
                tokens,
            ));
        }
        body.child(self.plan_controls(review, cx, tokens))
            .into_any_element()
    }

    fn plan_controls(
        &self,
        review: &DuplicateReview,
        cx: &mut Context<Self>,
        tokens: &Tokens,
    ) -> AnyElement {
        let marked: Vec<PathBuf> = review.marked();
        let off: Option<String> = plan_off(review);
        let state: Option<ActionState> = self
            .model
            .read(cx)
            .actions
            .state(&Slot::Cleanup(DUPLICATES_PLAN.to_owned()))
            .cloned();
        let selection: Option<TrashSelection> =
            review.result_id.clone().map(|result_id| TrashSelection {
                source: TrashSource::Duplicates(result_id),
                entries: marked.clone(),
            });
        let model: Entity<AppModel> = self.model.clone();
        v_flex()
            .gap(tokens::SPACE_2)
            .child(caption(
                "duplicates-selection",
                match marked.len() {
                    0 => "No copy is marked for a Trash plan.".to_owned(),
                    1 => "1 copy is marked for a Trash plan.".to_owned(),
                    n => format!("{n} copies are marked for a Trash plan."),
                },
                tokens,
            ))
            .child(
                h_flex().child(
                    ActionButton::new("duplicates-review", "Review Trash plan…")
                        .variant(ButtonVariant::Secondary)
                        .disabled(off.is_some())
                        .on_click(move |_, window, cx| {
                            if let Some(selection) = selection.clone() {
                                crate::screens::cleanup::open_trash(&model, selection, window, cx);
                            }
                        }),
                ),
            )
            .children(off.map(|reason| caption("duplicates-off", format!("Plan is off: {reason}"), tokens)))
            .child(caption(
                "duplicates-note",
                "A Trash plan moves the marked copies to the Trash after a confirmation, through the agent, and keeps one copy of each group. A move to the Trash reclaims no capacity until the Trash is emptied.",
                tokens,
            ))
            .children(state.map(|state| action_status("duplicates-plan-state", &state, tokens)))
            .into_any_element()
    }
}

impl Render for DuplicatesCard {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let tokens: &Tokens = Tokens::for_dark(cx.theme().is_dark());
        let mono: SharedString = cx.theme().mono_font_family.clone();
        let folder: Option<PathBuf> = self.folder(cx);
        let shown: String = match &self.detection {
            Detection::Running { root, .. } | Detection::Failed { root, .. } => {
                root.display().to_string()
            }
            Detection::Done(review) => review.root.display().to_string(),
            Detection::Idle => folder
                .as_ref()
                .map_or_else(|| "no folder".to_owned(), |path| path.display().to_string()),
        };
        let running: bool = matches!(self.detection, Detection::Running { .. });
        let start_folder: Option<PathBuf> = folder.clone();
        let mut controls = h_flex().gap(tokens::SPACE_2);
        controls = if running {
            controls.child(
                ActionButton::new("duplicates-cancel", "Cancel")
                    .variant(ButtonVariant::Quiet)
                    .on_click(cx.listener(|card, _, _, cx| {
                        card.cancel();
                        cx.notify();
                    })),
            )
        } else {
            controls
                .child(
                    ActionButton::new("duplicates-find", "Find duplicates")
                        .variant(ButtonVariant::Secondary)
                        .disabled(start_folder.is_none())
                        .on_click(cx.listener(move |card, _, _, cx| {
                            if let Some(root) = start_folder.clone() {
                                card.start(root, cx);
                            }
                        })),
                )
                .child(
                    ActionButton::new("duplicates-choose", "Choose folder…")
                        .variant(ButtonVariant::Quiet)
                        .on_click(cx.listener(|card, _, _, cx| card.choose_folder(cx))),
                )
        };
        let body: AnyElement = match &self.detection {
            Detection::Idle => caption(
                "duplicates-idle",
                "Find the files below the folder that have the same content, of at least 1 MiB. The detection reads the files and changes nothing.",
                tokens,
            ),
            Detection::Running {
                progress, started, ..
            } => caption(
                "duplicates-progress",
                progress_text(progress.as_ref(), started.elapsed().as_secs()),
                tokens,
            ),
            Detection::Failed { reason, .. } => caption(
                "duplicates-failed",
                format!("The detection did not run: {reason}"),
                tokens,
            ),
            Detection::Done(review) => self.result_body(review, &mono, cx, tokens),
        };
        Shell::new()
            .child(ShellHeader::new(IconName::Copy, "Duplicates").subtitle(shown))
            .child(
                Panel::new().child(
                    v_flex()
                        .gap(tokens::SPACE_3)
                        .child(controls)
                        .children(self.problem.clone().map(|problem| {
                            caption("duplicates-problem", format!("Problem: {problem}"), tokens)
                        }))
                        .child(body),
                ),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::{plan_off, progress_text, reclaim_text, summary_text};
    use crate::data::duplicates::{DuplicateProgress, fixture_review};
    use std::path::Path;
    use svalnir_agent::duplicates::DetectionStage;

    #[test]
    fn the_texts_use_the_figure_of_the_detection_and_say_unavailable() {
        let review = fixture_review(Path::new("/Users/fixture"), Path::new("/Users/fixture"));
        assert_eq!(reclaim_text(&review.groups[0]), "6.7 GB returns");
        let unknown = review
            .groups
            .iter()
            .find(|group| group.reclaim.is_err())
            .unwrap_or_else(|| panic!("a group with no figure"));
        assert!(reclaim_text(unknown).starts_with("— returns: unavailable"));
        let summary: String = summary_text(&review);
        assert!(summary.contains("6 groups"), "{summary}");
        assert!(summary.contains("unknown size for 1 group."), "{summary}");
        assert_eq!(
            progress_text(
                Some(&DuplicateProgress {
                    stage: DetectionStage::Content,
                    files: Some(14),
                    done: 3
                }),
                5
            ),
            "Full content: 3 of 14 files, 5 s."
        );
    }

    #[test]
    fn the_plan_is_off_with_no_mark_and_with_no_saved_result() {
        let mut review = fixture_review(Path::new("/Users/fixture"), Path::new("/Users/fixture"));
        assert_eq!(
            plan_off(&review).as_deref(),
            Some("Mark one or more copies.")
        );
        review.mark_all_but_suggested();
        assert_eq!(plan_off(&review), None);
        review.result_id = None;
        review.save_problem = Some("the state directory is not known".to_owned());
        assert!(
            plan_off(&review)
                .is_some_and(|reason| reason.contains("the state directory is not known"))
        );
    }
}
