//! The Cleanup section of the Storage screen (`DESIGN.md` §4, §7, §11): the
//! reviewed cleanup rules with their inspection, the options of a manual
//! plan, the confirmation of the sealed plan, and the state of its apply.
//!
//! An inspection reads and changes nothing. A plan is made only when the
//! user asks for it, and it is recorded and sent to the agent only after
//! the confirmation. With no agent, or for a rule in the lifecycle state
//! `proposed`, the plan is refused and nothing is written.

use crate::{
    actions::{
        Action, ActionState, Slot,
        browser::{
            BrowserGroup, BrowserRow, BrowserSort, BrowserState, BrowserView, age_days, browse,
            predicates,
        },
        cleanup::{
            CleanupBook, CleanupDraft, CleanupOptions, CleanupOutcome, CleanupProposal,
            CleanupSnapshot, MIN_SIZES, PlanKind, RuleInspection, TrashSelection, UnitRow,
            WORKTREE_KEPT, WorktreeConfirmation, WorktreeSelection, bytes_label, chart_rules,
            plan_gate,
        },
        queue::{QueueRow, QueueRowState},
    },
    data::{
        model::{Loadable, OperationPhase},
        store::AppModel,
    },
    screens::{
        common::{
            ago, body_line, caption, fact_with_copy, failed_body, inset, problem_lines,
            skeleton_rows, until,
        },
        controls::{TARGET_LIST_HEIGHT, footer, list_scroll, open_state_detail},
    },
    theme::{
        palette::category_color,
        tokens::{self, Tokens, to_hsla},
    },
    ui::focus::{Revealed, Revealer},
    ui::row_actions::path_row,
    ui::{
        action_button::{ActionButton, ButtonVariant},
        action_status::{action_status, action_status_short},
        chart_tip::TipContent,
        pill::{MonoTag, StatusPill, Tone},
        segmented::SegmentedControl,
        surface::{Panel, Shell, ShellHeader},
    },
    viz::{
        led::{LedChart, LedField},
        storage_layouts::{ChartItem, StorageLayout, bytes_per_cell, layout_field, scale_caption},
    },
};
use gpui_kit::{
    AnyElement, App, Entity, FocusHandle, FontWeight, InteractiveElement as _, IntoElement,
    ParentElement as _, Role, ScrollHandle, SharedString, StatefulInteractiveElement as _,
    Styled as _, TestSupportExt as _, Window,
    component::{
        ActiveTheme as _, IconName, WindowExt as _,
        checkbox::Checkbox,
        dialog::Dialog,
        h_flex,
        input::{Input, InputEvent, InputState},
        v_flex,
    },
    div, point,
    prelude::FluentBuilder as _,
    px,
};
use std::{path::PathBuf, sync::Arc, time::SystemTime};
use svalnir_agent::client::cleanup::exclusions::{ExclusionRow, ExclusionSize};
use svalnir_core::config::ExclusionScope;

/// The step of an arrow key in the target list.
const TARGET_ROW_STEP: f32 = 24.0;

/// The consent sentence of a rule whose command removes the whole cache.
pub const CLEAR_CONSENT: &str = "I understand that this plan clears the cache of the producer, also data that a project uses now. The next build downloads or compiles it again.";

/// The line above the apply button of a plan that clears a cache.
pub const CLEAR_LINE: &str = "This plan clears a cache: it also removes data that a project uses now, and the next build downloads or compiles it again.";

/// The sentence at the top of the section.
const INTRO: &str = "An inspection reads the roots of each rule and changes nothing. A plan is made only when you ask for it, and nothing is removed until you confirm the plan and the agent admits it.";

/// The tone of a lifecycle state: `brand` for a validated state, neutral
/// for `proposed`. A state is a fact, not an alarm.
fn lifecycle_tone(lifecycle: &str) -> Tone {
    if lifecycle.contains("validated") {
        Tone::Brand
    } else {
        Tone::Neutral
    }
}

/// The text of the size of a unit: the size and what it is, or an em dash.
#[must_use]
pub fn unit_size(unit: &UnitRow) -> String {
    match unit.size {
        Some(bytes) => {
            let partial: &str = if unit.partial { ", partial" } else { "" };
            format!(
                "{} {}{partial}",
                bytes_label(bytes),
                unit.size_kind.caption()
            )
        }
        None => "— not measured".to_owned(),
    }
}

fn unit_line(
    (rule, permits_plan): (&str, bool),
    index: usize,
    unit: &UnitRow,
    model_entity: &Entity<AppModel>,
    model: &AppModel,
    mono: &SharedString,
    tokens: &Tokens,
) -> AnyElement {
    let size: String = unit_size(unit);
    let reason: Option<String> = unit
        .reason
        .as_ref()
        .map(|reason| format!("Not eligible now: {reason}"));
    let label: String = match &reason {
        Some(reason) => format!("{}: {size}. {reason}", unit.path),
        None => format!("{}: {size}", unit.path),
    };
    let row = v_flex()
        .id(SharedString::from(format!("cleanup-unit-{rule}-{index}")))
        .role(Role::ListItem)
        .test_support()
        .aria_label(label)
        .min_w_0()
        .child(
            div()
                .font_family(mono.clone())
                .text_size(tokens::TEXT_CAPTION)
                .min_w_0()
                .child(unit.path.clone()),
        )
        .child(
            h_flex()
                .gap(tokens::SPACE_2)
                .flex_wrap()
                .text_size(tokens::TEXT_CAPTION)
                .text_color(to_hsla(tokens.muted_foreground))
                .child(div().font_family(mono.clone()).child(size))
                .children(
                    reason.map(|reason| div().text_color(to_hsla(tokens.warning)).child(reason)),
                ),
        )
        .children(unit.exclude_path.as_deref().map(|path| {
            exclude_control(
                &format!("cleanup-exclude-{rule}-{index}"),
                path,
                model_entity,
                model,
                tokens,
            )
        }))
        .children(worktree_control(
            rule,
            permits_plan,
            index,
            unit,
            model_entity,
            model,
            tokens,
        ));
    // Each unit is a focus stop with the row actions (§4, "Row menu").
    path_row(
        format!("cleanup-unit-{rule}-{index}"),
        row,
        PathBuf::from(&unit.path),
    )
    .into_any_element()
}

/// The plan control of one linked worktree (`WT-03`): "Plan removal…" for a
/// worktree with no work seen, and "Plan removal with work…" for one with
/// work, whose plan lists each item and needs a second confirmation. The
/// control is off when the lifecycle state permits no plan, or another plan
/// dialog is open. The plan builder makes each check again.
fn worktree_control(
    rule: &str,
    permits_plan: bool,
    index: usize,
    unit: &UnitRow,
    model_entity: &Entity<AppModel>,
    model: &AppModel,
    tokens: &Tokens,
) -> Option<AnyElement> {
    let mark = unit.worktree.as_ref().filter(|mark| mark.available)?;
    let label: &'static str = if mark.needs_with_work {
        "Plan removal with work…"
    } else {
        "Plan removal…"
    };
    let off: Option<&'static str> = if !permits_plan {
        Some("The lifecycle state of the rule permits no plan in this build.")
    } else if model.cleanup_book.open_rule().is_some() {
        Some("A plan dialog is open, so this control is off until it closes.")
    } else if model.actions.is_busy(&Slot::Cleanup(rule.to_owned())) {
        Some("A worktree plan is being sent; this control is off until its state is known.")
    } else {
        None
    };
    let opener: Entity<AppModel> = model_entity.clone();
    let selection: WorktreeSelection = WorktreeSelection {
        path: mark.plan_path.clone(),
        with_work: mark.needs_with_work,
    };
    Some(
        v_flex()
            .gap(tokens::SPACE_1)
            .child(
                h_flex().child(
                    ActionButton::new(
                        SharedString::from(format!("cleanup-worktree-plan-{rule}-{index}")),
                        label,
                    )
                    .accessible_label(format!("{label} {}", unit.path))
                    .variant(ButtonVariant::Secondary)
                    .fit()
                    .disabled(off.is_some())
                    .on_click(move |_, window, cx| {
                        open_worktree(&opener, selection.clone(), window, cx);
                    }),
                ),
            )
            .children(off.map(|reason| {
                caption(
                    format!("cleanup-worktree-gate-{rule}-{index}"),
                    format!("Plan is off: {reason}"),
                    tokens,
                )
            }))
            .into_any_element(),
    )
}

/// The "Exclude" control of a path, with the state line of its last change.
/// An exclusion only adds protection: it is a new configuration document
/// that the window validates and activates as `config apply` does.
fn exclude_control(
    id: &str,
    path: &str,
    model_entity: &Entity<AppModel>,
    model: &AppModel,
    tokens: &Tokens,
) -> AnyElement {
    let slot: Slot = Slot::Exclusion(path.to_owned());
    let sender: Entity<AppModel> = model_entity.clone();
    let target: String = path.to_owned();
    h_flex()
        .gap(tokens::SPACE_2)
        .items_start()
        .flex_wrap()
        .child(
            ActionButton::new(SharedString::from(id.to_owned()), "Exclude")
                .accessible_label(format!("Exclude {path}"))
                .variant(ButtonVariant::Quiet)
                .loading(model.actions.is_busy(&slot))
                .on_click(move |_, _, cx| {
                    let action = Action::Exclude {
                        path: target.clone(),
                        scope: ExclusionScope::ManualAndAutomatic,
                        add: true,
                    };
                    sender.update(cx, |model, cx| model.run_action(action, cx));
                }),
        )
        .children(model.actions.state(&slot).map(|state| {
            div().flex_1().min_w_0().child(action_status_short(
                SharedString::from(format!("{id}-state")),
                state,
                tokens,
            ))
        }))
        .into_any_element()
}

/// The text of the size of an exclusion, or the reason for no size.
#[must_use]
pub fn exclusion_size(size: &ExclusionSize) -> String {
    match size {
        ExclusionSize::Measured {
            allocated_bytes,
            complete: true,
        } => format!("{} allocated", bytes_label(*allocated_bytes)),
        ExclusionSize::Measured {
            allocated_bytes, ..
        } => format!(
            "at least {} allocated (the measurement stopped at its bound)",
            bytes_label(*allocated_bytes)
        ),
        ExclusionSize::Unavailable { reason } => format!("— no size: {reason}"),
    }
}

/// The path exclusions of the configuration in effect (`DESIGN.md` §4,
/// "Exclusion list"): each with its scope and its size, a remove control
/// for a path that the user added, and none for a default protection.
fn exclusions_block(
    model_entity: &Entity<AppModel>,
    model: &AppModel,
    mono: &SharedString,
    tokens: &Tokens,
) -> AnyElement {
    let rows: Vec<AnyElement> = match &model.exclusions {
        Loadable::Loading => vec![skeleton_rows(2)],
        Loadable::Unavailable(reason) => {
            vec![failed_body("cleanup-exclusions-failed", reason, tokens)]
        }
        Loadable::Ready(rows) | Loadable::Stale(rows) => rows
            .iter()
            .enumerate()
            .map(|(index, row)| exclusion_row(index, row, model_entity, model, mono, tokens))
            .collect(),
    };
    v_flex()
        .id("cleanup-exclusions")
        .test_support()
        .role(Role::List)
        .aria_label("Path exclusions of the configuration in effect")
        .gap(tokens::SPACE_2)
        .pt(tokens::SPACE_3)
        .border_t_1()
        .border_color(to_hsla(tokens.border))
        .child(
            div()
                .text_size(tokens::TEXT_DATA)
                .font_weight(FontWeight::SEMIBOLD)
                .child("Path exclusions"),
        )
        .child(caption(
            "cleanup-exclusions-intro",
            "An exclusion only adds protection: no action includes the path or a path below it. Each change is a new configuration that the window validates and activates as config apply does. A default protection of a personal folder has no remove control.",
            tokens,
        ))
        .children(rows)
        .into_any_element()
}

fn exclusion_row(
    index: usize,
    row: &ExclusionRow,
    model_entity: &Entity<AppModel>,
    model: &AppModel,
    mono: &SharedString,
    tokens: &Tokens,
) -> AnyElement {
    let scope: &str = match row.scope {
        ExclusionScope::ManualAndAutomatic => "Manual and automatic",
        ExclusionScope::Automatic => "Automatic disk-guard work",
    };
    let size: String = exclusion_size(&row.size);
    let slot: Slot = Slot::Exclusion(row.path.clone());
    let control: AnyElement = if row.default_protection {
        StatusPill::new("Default protection", Tone::Brand)
            .icon(IconName::Info)
            .into_any_element()
    } else {
        let sender: Entity<AppModel> = model_entity.clone();
        let path: String = row.path.clone();
        let list = row.scope;
        ActionButton::new(
            SharedString::from(format!("cleanup-exclusion-remove-{index}")),
            "Remove",
        )
        .accessible_label(format!("Remove the exclusion of {}", row.path))
        .variant(ButtonVariant::Quiet)
        .loading(model.actions.is_busy(&slot))
        .on_click(move |_, _, cx| {
            let action = Action::Exclude {
                path: path.clone(),
                scope: list,
                add: false,
            };
            sender.update(cx, |model, cx| model.run_action(action, cx));
        })
        .into_any_element()
    };
    v_flex()
        .id(SharedString::from(format!("cleanup-exclusion-{index}")))
        .test_support()
        .role(Role::ListItem)
        .aria_label(format!(
            "{}: {scope}, {size}{}",
            row.path,
            if row.default_protection {
                ", default protection"
            } else {
                ""
            }
        ))
        .min_w_0()
        .child(
            h_flex()
                .gap(tokens::SPACE_2)
                .items_center()
                .flex_wrap()
                .child(
                    div()
                        .font_family(mono.clone())
                        .text_size(tokens::TEXT_CAPTION)
                        .child(row.path.clone()),
                )
                .child(control),
        )
        .child(
            div()
                .text_size(tokens::TEXT_CAPTION)
                .text_color(to_hsla(tokens.muted_foreground))
                .child(format!("{scope} · {size}")),
        )
        .children(model.actions.state(&slot).map(|state| {
            action_status_short(
                SharedString::from(format!("cleanup-exclusion-state-{index}")),
                state,
                tokens,
            )
        }))
        .into_any_element()
}

/// A checkbox in a wrapper that has the id, so that the keyboard, the
/// pointer, and a test reach it.
fn option_checkbox(
    id: &str,
    label: &'static str,
    checked: bool,
    model: &Entity<AppModel>,
    rule: &str,
    change: fn(&mut CleanupOptions, bool),
) -> AnyElement {
    let model: Entity<AppModel> = model.clone();
    let rule: String = rule.to_owned();
    h_flex()
        .id(SharedString::from(id.to_owned()))
        .test_support()
        .aria_label(format!(
            "{label} ({})",
            if checked { "checked" } else { "not checked" }
        ))
        .child(Revealed::new(
            format!("{id}-box"),
            Checkbox::new(SharedString::from(format!("{id}-box")))
                .label(label)
                .checked(checked)
                .on_click(move |value, _, cx| {
                    let value: bool = *value;
                    model.update(cx, |model, cx| {
                        let mut options: CleanupOptions = model.cleanup_book.options(&rule);
                        change(&mut options, value);
                        model.set_cleanup_options(&rule, options, cx);
                    });
                }),
        ))
        .into_any_element()
}

fn min_size_control(
    rule: &str,
    options: CleanupOptions,
    model: &Entity<AppModel>,
    tokens: &Tokens,
) -> AnyElement {
    let active: usize = MIN_SIZES
        .iter()
        .position(|(size, _)| *size == options.min_size)
        .unwrap_or(0);
    let model: Entity<AppModel> = model.clone();
    let owned: String = rule.to_owned();
    h_flex()
        .gap(tokens::SPACE_2)
        .items_center()
        .flex_wrap()
        .child(
            div()
                .text_size(tokens::TEXT_DATA)
                .text_color(to_hsla(tokens.muted_foreground))
                .child("Minimum size"),
        )
        .child(
            SegmentedControl::new(
                SharedString::from(format!("cleanup-min-{rule}")),
                format!("Minimum size of a unit of {rule}"),
                MIN_SIZES
                    .iter()
                    .enumerate()
                    .map(|(index, (_, label))| {
                        (
                            SharedString::from(format!("cleanup-min-{rule}-{index}")),
                            SharedString::from(*label),
                        )
                    })
                    .collect(),
                active,
            )
            .track(to_hsla(tokens.surface_inset))
            .on_change(move |index, _, cx| {
                if let Some((size, _)) = MIN_SIZES.get(index) {
                    let size: Option<u64> = *size;
                    model.update(cx, |model, cx| {
                        let mut options: CleanupOptions = model.cleanup_book.options(&owned);
                        options.min_size = size;
                        model.set_cleanup_options(&owned, options, cx);
                    });
                }
            }),
        )
        .into_any_element()
}

/// The plan control of a rule, the reason when it is off, and the state of
/// its last plan.
/// The outcome line of a cleanup operation with a final record (`DESIGN.md`
/// §6): the icon and the name of the state, then two figures with two
/// labels: the removal that the executor verified, and the observed
/// capacity change. Each value is the value that the journal has; nothing
/// moves toward it.
fn outcome_line(
    rule: &str,
    state: &ActionState,
    phase: OperationPhase,
    name: &str,
    outcome: &CleanupOutcome,
    mono: &SharedString,
    tokens: &Tokens,
) -> AnyElement {
    let (pill, tone, icon) = state.pill();
    let removed: String = outcome.removed_text();
    let capacity: String = outcome.capacity_text();
    let figure = |id: String, text: String| {
        div()
            .id(SharedString::from(id))
            .font_family(mono.clone())
            .text_size(tokens::TEXT_CAPTION)
            .min_w_0()
            .child(text)
    };
    let note: Option<String> = match phase {
        OperationPhase::Unknown => Some(
            "The outcome is not known. Check the targets, then acknowledge the operation in History."
                .to_owned(),
        ),
        OperationPhase::Partial => Some(format!(
            "{} of {} targets not done ({name}).",
            outcome.targets.saturating_sub(outcome.verified_targets),
            outcome.targets
        )),
        _ => None,
    };
    v_flex()
        .id(SharedString::from(format!("cleanup-outcome-{rule}")))
        .test_support()
        .role(Role::Status)
        .aria_label(format!("{pill}: {}", outcome.sentence(phase)))
        .min_w_0()
        .gap(tokens::SPACE_1)
        .child(StatusPill::new(pill, tone).icon(icon))
        .child(figure(format!("cleanup-outcome-removed-{rule}"), removed))
        .child(figure(format!("cleanup-outcome-capacity-{rule}"), capacity))
        .children(note.map(|note| {
            div()
                .text_size(tokens::TEXT_CAPTION)
                .text_color(to_hsla(tokens.warning))
                .child(note)
        }))
        .children(outcome.shortfall_hint().map(|hint| {
            div()
                .id(SharedString::from(format!("cleanup-outcome-hint-{rule}")))
                .text_size(tokens::TEXT_CAPTION)
                .text_color(to_hsla(tokens.muted_foreground))
                .child(hint)
        }))
        .into_any_element()
}

/// The state line of the last plan of `rule`, with its Details button, or
/// `None` before the first plan.
fn plan_state(
    rule: &RuleInspection,
    model_entity: &Entity<AppModel>,
    model: &AppModel,
    mono: &SharedString,
    tokens: &Tokens,
) -> Option<AnyElement> {
    let slot: Slot = Slot::Cleanup(rule.rule.clone());
    let state = model.actions.state(&slot)?;
    {
        let opener: Entity<AppModel> = model_entity.clone();
        let title: String = format!("Last plan of {}", rule.rule);
        let detail_slot: Slot = slot.clone();
        Some(
            h_flex()
                .w_full()
                .min_w_0()
                .items_start()
                .gap(tokens::SPACE_2)
                .child(
                    div().flex_1().min_w_0().child(match state {
                        // The outcome line replaces the state line once the
                        // window read the outcome of the final record.
                        ActionState::Finished {
                            phase,
                            state: name,
                            outcome: Some(outcome),
                            ..
                        } => outcome_line(&rule.rule, state, *phase, name, outcome, mono, tokens),
                        _ => action_status_short(
                            SharedString::from(format!("cleanup-state-{}", rule.rule)),
                            state,
                            tokens,
                        )
                        .into_any_element(),
                    }),
                )
                .child(
                    ActionButton::new(
                        SharedString::from(format!("cleanup-details-{}", rule.rule)),
                        "Details",
                    )
                    .accessible_label(format!("Details of the last plan of {}", rule.rule))
                    .variant(ButtonVariant::Quiet)
                    .on_click(move |_, window, cx| {
                        open_state_detail(&opener, detail_slot.clone(), title.clone(), window, cx);
                    }),
                )
                .into_any_element(),
        )
    }
}

/// The caption of the worktree rule in place of a plan control: each
/// worktree has its own control.
fn worktree_rule_caption(rule: &RuleInspection, tokens: &Tokens) -> AnyElement {
    caption(
        format!("cleanup-gate-{}", rule.rule),
        match rule.dim_reason() {
            Some(reason) => format!("Each worktree has its own plan control. {reason}"),
            None => "Each worktree has its own plan control. The plan moves the worktree directory and then its record to the Trash.".to_owned(),
        },
        tokens,
    )
}

fn plan_controls(
    rule: &RuleInspection,
    model_entity: &Entity<AppModel>,
    model: &AppModel,
    mono: &SharedString,
    tokens: &Tokens,
) -> Vec<AnyElement> {
    let Some(kind) = rule.plan else {
        return vec![caption(
            format!("cleanup-gate-{}", rule.rule),
            "Inspection only: this build has no plan for this rule.",
            tokens,
        )];
    };
    // A worktree plan is for one worktree: each worktree has its control.
    if kind == PlanKind::Worktree {
        let mut out: Vec<AnyElement> = vec![worktree_rule_caption(rule, tokens)];
        out.extend(plan_state(rule, model_entity, model, mono, tokens));
        return out;
    }
    let options: CleanupOptions = model.cleanup_book.options(&rule.rule);
    let slot: Slot = Slot::Cleanup(rule.rule.clone());
    let busy: bool = model.actions.is_busy(&slot);
    let open: Option<&str> = model.cleanup_book.open_rule();
    let reason: Option<&'static str> = plan_gate(rule, &options).or_else(|| {
        open.filter(|open| *open != rule.rule).map(
            |_| "The plan of a different rule is open, so this control is off until it closes.",
        )
    });
    let mut out: Vec<AnyElement> = Vec::new();
    let opener: Entity<AppModel> = model_entity.clone();
    let id: String = rule.rule.clone();
    out.push(
        h_flex()
            .gap(tokens::SPACE_2)
            .items_center()
            .flex_wrap()
            .child(
                ActionButton::new(
                    SharedString::from(format!("cleanup-plan-{}", rule.rule)),
                    match kind {
                        PlanKind::Evict => "Make eviction plan…",
                        PlanKind::Owner => "Make command plan…",
                        PlanKind::Trash => "Review Trash plan…",
                        PlanKind::Worktree => "Plan removal…",
                    },
                )
                .accessible_label(match kind {
                    PlanKind::Evict => format!("Make eviction plan of {}…", rule.rule),
                    PlanKind::Owner => format!("Make command plan of {}…", rule.rule),
                    PlanKind::Trash => format!("Review Trash plan of {}…", rule.rule),
                    PlanKind::Worktree => format!("Plan removal of a worktree of {}…", rule.rule),
                })
                .variant(ButtonVariant::Secondary)
                .loading(busy)
                .disabled(reason.is_some())
                .on_click(move |_, window, cx| {
                    open_cleanup(&opener, &id, kind, window, cx);
                }),
            )
            .child(queue_checkbox(&rule.rule, model_entity, model))
            .into_any_element(),
    );
    if let Some(reason) = reason {
        out.push(caption(
            format!("cleanup-gate-{}", rule.rule),
            format!("Plan is off: {reason}"),
            tokens,
        ));
    }
    out.extend(plan_state(rule, model_entity, model, mono, tokens));
    out
}

/// The first line of a rule: its identity, family, producer, revision, and
/// lifecycle state.
fn rule_heading(rule: &RuleInspection, tokens: &Tokens) -> AnyElement {
    let id: &str = rule.rule.as_str();
    h_flex()
        .gap(tokens::SPACE_2)
        .items_center()
        .flex_wrap()
        .child(MonoTag::new(
            SharedString::from(format!("cleanup-tag-{id}")),
            id.to_owned(),
        ))
        .child(
            div()
                .text_size(tokens::TEXT_DATA)
                .text_color(to_hsla(tokens.muted_foreground))
                .child(format!(
                    "{} · {} · revision {}",
                    rule.family.label(),
                    rule.producer,
                    rule.revision
                )),
        )
        .child(
            StatusPill::new(rule.lifecycle.clone(), lifecycle_tone(&rule.lifecycle))
                .id(SharedString::from(format!("cleanup-lifecycle-{id}"))),
        )
        .into_any_element()
}

/// The roots and the units of the inspection of a rule.
fn rule_findings(
    rule: &RuleInspection,
    model_entity: &Entity<AppModel>,
    model: &AppModel,
    mono: &SharedString,
    tokens: &Tokens,
) -> Vec<AnyElement> {
    let id: &str = rule.rule.as_str();
    let mut out: Vec<AnyElement> = Vec::new();
    // A rule with more than one layout shows the state of each, for example
    // the orphan layout of the derived data of Xcode.
    if rule.layouts.len() > 1 {
        for (index, (layout, state)) in rule.layouts.iter().enumerate() {
            out.push(caption(
                format!("cleanup-layout-{id}-{index}"),
                format!("Layout {layout}: {state}"),
                tokens,
            ));
        }
    }
    for (index, root) in rule.roots.iter().enumerate() {
        out.push(
            div()
                .id(SharedString::from(format!("cleanup-root-{id}-{index}")))
                .test_support()
                .aria_label(format!("Root {}: {}", root.path, root.state))
                .text_size(tokens::TEXT_CAPTION)
                .text_color(to_hsla(tokens.muted_foreground))
                .child(
                    h_flex()
                        .gap(tokens::SPACE_2)
                        .flex_wrap()
                        .child("Root")
                        .child(div().font_family(mono.clone()).child(root.path.clone()))
                        .child(root.state.clone()),
                )
                .into_any_element(),
        );
    }
    if !rule.units.is_empty() {
        let mut list = v_flex()
            .id(SharedString::from(format!("cleanup-units-{id}")))
            .role(Role::List)
            .gap(tokens::SPACE_2)
            .min_w_0();
        for (index, unit) in rule.units.iter().enumerate() {
            list = list.child(unit_line(
                (id, rule.permits_plan),
                index,
                unit,
                model_entity,
                model,
                mono,
                tokens,
            ));
        }
        if rule.units_omitted > 0 {
            list = list.child(caption(
                format!("cleanup-units-more-{id}"),
                format!("And {} more units.", rule.units_omitted),
                tokens,
            ));
        }
        out.push(div().w_full().child(inset(list, tokens)).into_any_element());
    }
    out
}

/// The owner command of a rule as the inspection resolved it.
fn owner_inset(rule: &RuleInspection, mono: &SharedString, tokens: &Tokens) -> Option<AnyElement> {
    let owner = rule.owner.as_ref()?;
    let id: &str = rule.rule.as_str();
    Some(
        div()
            .w_full()
            .child(inset(
                v_flex()
                    .gap(tokens::SPACE_1)
                    .child(
                        div()
                            .id(SharedString::from(format!("cleanup-command-{id}")))
                            .test_support()
                            .aria_label(format!("Command ({}): {}", owner.kind, owner.command))
                            .font_family(mono.clone())
                            .text_size(tokens::TEXT_CAPTION)
                            .child(owner.command.clone()),
                    )
                    .children(owner.environment.iter().map(|entry| {
                        div()
                            .font_family(mono.clone())
                            .text_size(tokens::TEXT_OVERLINE)
                            .text_color(to_hsla(tokens.muted_foreground))
                            .child(entry.clone())
                    }))
                    .child(
                        div()
                            .text_size(tokens::TEXT_CAPTION)
                            .text_color(to_hsla(tokens.muted_foreground))
                            .child(format!("{} {}", owner.effect, owner.consequence)),
                    ),
                tokens,
            ))
            .into_any_element(),
    )
}

/// The label of the option `--allow-unmarked` of
/// `project.dependency-directory`.
const UNMARKED_CONSENT: &str = "Include directories with no project marker, such as a .venv with pyvenv.cfg. Each other check applies; for this manual plan only.";

/// The options of the plan of a rule that the rule permits.
fn plan_options(
    rule: &RuleInspection,
    options: CleanupOptions,
    model_entity: &Entity<AppModel>,
    tokens: &Tokens,
) -> Vec<AnyElement> {
    let id: &str = rule.rule.as_str();
    let mut out: Vec<AnyElement> = Vec::new();
    if rule.plan.is_none() {
        return out;
    }
    if rule.project_options {
        out.push(option_checkbox(
            &format!("cleanup-active-{id}"),
            "Include active projects. A busy project is never included.",
            options.include_active,
            model_entity,
            id,
            |options, value| options.include_active = value,
        ));
        out.push(option_checkbox(
            &format!("cleanup-unmarked-{id}"),
            UNMARKED_CONSENT,
            options.allow_unmarked,
            model_entity,
            id,
            |options, value| options.allow_unmarked = value,
        ));
        out.push(min_size_control(id, options, model_entity, tokens));
    }
    if rule.needs_clear {
        out.push(option_checkbox(
            &format!("cleanup-clear-{id}"),
            CLEAR_CONSENT,
            options.include_clear,
            model_entity,
            id,
            |options, value| options.include_clear = value,
        ));
    }
    out
}

fn rule_block(
    rule: &RuleInspection,
    model_entity: &Entity<AppModel>,
    model: &AppModel,
    mono: &SharedString,
    tokens: &Tokens,
) -> AnyElement {
    let id: &str = rule.rule.as_str();
    let options: CleanupOptions = model.cleanup_book.options(id);
    let selected: bool = model.cleanup_book.selected.as_deref() == Some(id);
    v_flex()
        .id(SharedString::from(format!("cleanup-rule-{id}")))
        .test_support()
        .aria_label(format!(
            "Rule {id}, revision {}, {}, lifecycle state {}{}",
            rule.revision,
            rule.family.label(),
            rule.lifecycle,
            if selected {
                ", selected in the reclaim chart"
            } else {
                ""
            }
        ))
        .items_start()
        .gap(tokens::SPACE_2)
        .py(tokens::SPACE_3)
        .border_t_1()
        .border_color(to_hsla(tokens.border))
        .when(selected, |block| {
            block
                .px(tokens::SPACE_2)
                .border_l_2()
                .border_color(to_hsla(tokens.brand))
        })
        .child(rule_heading(rule, tokens))
        .children(rule_findings(rule, model_entity, model, mono, tokens))
        .children(owner_inset(rule, mono, tokens))
        .children(rule.notes.iter().enumerate().map(|(index, note)| {
            caption(format!("cleanup-note-{id}-{index}"), note.clone(), tokens)
        }))
        .children(
            rule.problem
                .as_ref()
                .map(|problem| {
                    problem_lines(
                        &format!("cleanup-{id}"),
                        std::slice::from_ref(problem),
                        tokens,
                    )
                })
                .into_iter()
                .flatten(),
        )
        .children(plan_options(rule, options, model_entity, tokens))
        .children(plan_controls(rule, model_entity, model, mono, tokens))
        .into_any_element()
}

fn warning_text(reading: &Loadable<svalnir_agent::capacity::ThresholdForecast>) -> String {
    use svalnir_agent::capacity::{NoEstimateReason, TimeToThreshold};
    let value = match reading {
        Loadable::Ready(value) => value,
        Loadable::Loading => return "Checking the free space trend…".into(),
        Loadable::Unavailable(_) | Loadable::Stale(_) => {
            return "Free space forecast unavailable. Check agent status and sample history."
                .into();
        }
    };
    let size = chart_bytes(value.threshold_bytes.get());
    match &value.result {
        TimeToThreshold::Estimate(estimate) => {
            let minutes = estimate.remaining_ns.get().div_ceil(60_000_000_000);
            let duration = if minutes >= 120 {
                format!("{} h", minutes / 60)
            } else {
                format!("{minutes} min")
            };
            format!("At last check, estimated time to {size} available was {duration}.")
        }
        TimeToThreshold::NoEstimate {
            reason: NoEstimateReason::AtOrBelowThreshold,
        } => format!("At last check, available space was at or below {size}."),
        TimeToThreshold::NoEstimate {
            reason: NoEstimateReason::CapacityNotFalling,
        } => {
            format!("Available space was stable or rising at last check. Warning level is {size}.")
        }
        TimeToThreshold::NoEstimate { .. } => format!(
            "No reliable forecast for {size} available. Recent continuous samples are required."
        ),
    }
}

fn interval_advice(days: u32, interval: Option<i64>) -> Option<&'static str> {
    if interval? < i64::from(days) * 86_400 {
        return None;
    }
    Some(if days == 30 {
        "History covers 30 days. Choose a shorter inspection interval in Automation to keep two scheduled measurements."
    } else {
        "The inspection interval is at least as long as this period. Select a longer period or schedule more frequent inspections in Automation."
    })
}

fn scheduled_interval(model: &AppModel) -> Option<i64> {
    let schedule = model.archive.schedule.as_ref()?.as_ref().ok()?.as_ref()?;
    Some(schedule.inspection.as_ref()?.interval_seconds)
}

fn growth_block(model_entity: &Entity<AppModel>, model: &AppModel, tokens: &Tokens) -> AnyElement {
    const DAYS: [u32; 3] = [1, 7, 30];
    let selector = model_entity.clone();
    let tabs = SegmentedControl::new(
        "cleanup-growth-window",
        "Period for growth by rule",
        browser_segments("cleanup-growth-window", &["1 day", "7 days", "30 days"]),
        DAYS.iter()
            .position(|days| *days == model.growth_days)
            .unwrap_or(1),
    )
    .track(to_hsla(tokens.surface_inset))
    .on_change(move |index, _, cx| {
        if let Some(&days) = DAYS.get(index) {
            selector.update(cx, |model, cx| model.read_growth(days, cx));
        }
    });
    let mut block = v_flex().gap(tokens::SPACE_2).child(
        h_flex()
            .flex_wrap()
            .items_center()
            .gap(tokens::SPACE_2)
            .child(caption(
                "cleanup-growth-title",
                "Growth by rule (estimated)",
                tokens,
            ))
            .child(tabs),
    );
    let status = match &model.growth {
        Loadable::Loading => "Reading past inspections…".to_owned(),
        Loadable::Unavailable(reason) => format!("Cannot read past inspections. {reason}"),
        Loadable::Ready(rows) | Loadable::Stale(rows) => {
            let mut total = 0;
            let mut shown = 0;
            for row in rows
                .iter()
                .filter(|row| row.complete && row.last_unix_s > row.first_unix_s)
            {
                total += 1;
                if row.growth_bytes <= 0 || shown >= 5 {
                    continue;
                }
                let span = row.last_unix_s.abs_diff(row.first_unix_s) / 3_600;
                let text = format!(
                    "{} · {}   +{}   ({} to {} over {span} h)",
                    row.rule_id,
                    row.source.as_str(),
                    chart_bytes(row.growth_bytes.unsigned_abs()),
                    chart_bytes(row.first_bytes),
                    chart_bytes(row.last_bytes)
                );
                block = block.child(caption(format!("cleanup-growth-row-{shown}"), text, tokens));
                shown += 1;
            }
            if total == 0 {
                "Each rule needs two complete measurements with matching roots, settings and source. Use scheduled inspections or run svalnir clean inspect --all.".to_owned()
            } else if shown == 0 {
                "No measured rule grew in this period.".to_owned()
            } else {
                "Up to five largest increases in estimated size. Actual free space can change independently.".to_owned()
            }
        }
    };
    block
        .child(caption("cleanup-growth-status", status, tokens))
        .children(
            interval_advice(model.growth_days, scheduled_interval(model))
                .map(|advice| caption("cleanup-growth-interval", advice, tokens)),
        )
        .children(model.growth_checked_at.map(|at| {
            caption(
                "cleanup-checked-at",
                format!(
                    "Growth and forecast last checked {} {}",
                    crate::ui::data_state::date_text(at, None),
                    crate::viz::session::clock_seconds_text(at, None)
                ),
                tokens,
            )
        }))
        .child(caption(
            "cleanup-warning-forecast",
            warning_text(&model.warning_forecast),
            tokens,
        ))
        .into_any_element()
}

/// The Cleanup card of the Storage screen.
pub fn cleanup_card(
    model_entity: &Entity<AppModel>,
    model: &AppModel,
    filter: Option<&Entity<InputState>>,
    mono: &SharedString,
    now: SystemTime,
    dark: bool,
    tokens: &Tokens,
) -> AnyElement {
    let refresher: Entity<AppModel> = model_entity.clone();
    let header: ShellHeader = ShellHeader::new(IconName::Delete, "Cleanup rules")
        .subtitle("Manual plans of the reviewed rules")
        .aside(
            ActionButton::new("cleanup-inspect", "Inspect again")
                .variant(ButtonVariant::Quiet)
                .loading(model.is_inspecting())
                .on_click(move |_, _, cx| {
                    refresher.update(cx, AppModel::inspect_cleanup);
                }),
        );
    let body: AnyElement = match &model.cleanup {
        Loadable::Loading => skeleton_rows(4),
        Loadable::Unavailable(reason) => failed_body("cleanup-failed", reason, tokens),
        Loadable::Ready(snapshot) | Loadable::Stale(snapshot) => rules_body(
            snapshot,
            model_entity,
            model,
            filter,
            mono,
            now,
            dark,
            tokens,
        ),
    };
    Shell::new()
        .child(header)
        .child(
            Panel::new().child(
                v_flex()
                    .gap(tokens::SPACE_2)
                    .child(caption("cleanup-intro", INTRO, tokens))
                    .child(growth_block(model_entity, model, tokens))
                    .child(body),
            ),
        )
        .into_any_element()
}

/// The columns and the rows of the lattice of the reclaim chart.
const CHART_COLUMNS: u16 = 96;
const CHART_ROWS: u16 = 14;

/// The size text of the reclaim chart, in the units of its tile labels and
/// of its scale, so the chart, its cards, and its key agree.
fn chart_bytes(bytes: u64) -> String {
    let (value, unit) = crate::ui::data_state::format_bytes(bytes);
    format!("{value} {unit}")
}

/// The Removal pattern (`DESIGN.md` §6): the tile of a rule whose operation
/// runs or ended after the inspection keeps its place and its size, and its
/// fill is the share of its targets with no verified removal, so the cells
/// at its end show the empty lattice. Each other tile is unchanged.
pub fn apply_removals(field: &mut LedField, tiles: &[(&RuleInspection, u64)], book: &CleanupBook) {
    for ((rule, _), segment) in tiles.iter().zip(field.segments.iter_mut()) {
        if let Some(removal) = book.removal(&rule.rule) {
            segment.fill = removal.fill();
        }
    }
}

/// The card of each tile of the reclaim chart.
fn chart_tips(tiles: &[(&RuleInspection, u64)], book: &CleanupBook) -> Vec<TipContent> {
    tiles
        .iter()
        .map(|(rule, figure)| {
            let tip = TipContent::new(rule.rule.clone())
                .aside(format!("about {}", chart_bytes(*figure)))
                .row("Lifecycle state", rule.lifecycle.clone())
                .row("Family", rule.family.label());
            let tip = match book.removal(&rule.rule) {
                Some(removal) => tip.row("Operation", removal.text()),
                None => tip,
            };
            let tip = if rule.units_omitted > 0 {
                tip.row(
                    "Not counted",
                    format!("{} units that the list does not show", rule.units_omitted),
                )
            } else {
                tip
            };
            match rule.dim_reason() {
                Some(reason) => tip.note(format!("Dim. {reason}")),
                None => tip.note("Estimate: not a promise of a capacity change."),
            }
        })
        .collect()
}

/// The key below the reclaim chart: one button for each tile, which
/// selects the rule block, so that the keyboard reaches each tile.
fn chart_key(
    tiles: &[(&RuleInspection, u64)],
    names: Vec<String>,
    model_entity: &Entity<AppModel>,
    model: &AppModel,
) -> AnyElement {
    h_flex()
        .id("cleanup-reclaim-key")
        .test_support()
        .role(Role::List)
        .aria_label("Tiles of the reclaim chart")
        .flex_wrap()
        .gap(tokens::SPACE_2)
        .children(
            tiles
                .iter()
                .zip(names)
                .enumerate()
                .map(|(index, ((rule, figure), name))| {
                    let selector: Entity<AppModel> = model_entity.clone();
                    let selected: bool =
                        model.cleanup_book.selected.as_deref() == Some(name.as_str());
                    let dim: &str = if rule.dim_reason().is_some() {
                        ", dim"
                    } else {
                        ""
                    };
                    let removed: String = model
                        .cleanup_book
                        .removal(&name)
                        .map_or_else(String::new, |removal| format!(", {}", removal.text()));
                    let removed: String = if model.cleanup_book.queue.selection.contains(&name) {
                        format!("{removed}, selected for review")
                    } else {
                        removed
                    };
                    ActionButton::new(
                        SharedString::from(format!("cleanup-tile-{index}")),
                        format!("{name}: about {}{dim}{removed}", chart_bytes(*figure)),
                    )
                    .variant(if selected {
                        ButtonVariant::Secondary
                    } else {
                        ButtonVariant::Quiet
                    })
                    .on_click(move |_, _, cx| {
                        let rule: String = name.clone();
                        selector.update(cx, |model, cx| {
                            model.cleanup_book.selected = Some(rule);
                            cx.notify();
                        });
                    })
                    .into_any_element()
                }),
        )
        .into_any_element()
}

/// The reclaim chart above the rule list (`DESIGN.md` §5, "Reclaim
/// chart"): the tiles layout of the LED matrix with one tile for each rule
/// that has a reclaim figure, the area of a tile is the figure of its rule.
/// A tile, and its button in the key below the chart, selects the rule
/// block. A tile of a rule whose lifecycle state permits no plan is dim, and
/// its card and button state the reason.
fn reclaim_chart(
    snapshot: &CleanupSnapshot,
    model_entity: &Entity<AppModel>,
    model: &AppModel,
    dark: bool,
    tokens: &Tokens,
) -> Option<AnyElement> {
    let tiles: Vec<(&RuleInspection, u64)> = chart_rules(snapshot);
    if tiles.is_empty() {
        return None;
    }
    let items: Vec<ChartItem> = tiles
        .iter()
        .enumerate()
        .map(|(index, (rule, figure))| ChartItem {
            label: rule.rule.clone(),
            bytes: *figure,
            color: to_hsla(category_color(index, dark)),
            activatable: true,
            inert: rule.dim_reason().is_some(),
            density: None,
            change: None,
            area: None,
        })
        .collect();
    let total: u64 = items
        .iter()
        .map(|item| item.bytes)
        .fold(0, u64::saturating_add);
    let (mut field, labels) = layout_field(
        &items,
        total,
        None,
        StorageLayout::Tiles,
        CHART_COLUMNS,
        CHART_ROWS,
    );
    apply_removals(&mut field, &tiles, &model.cleanup_book);
    let per_cell: u64 = bytes_per_cell(&items, &field);
    let describe = |rule: &RuleInspection, figure: u64| -> String {
        let dim: String = rule
            .dim_reason()
            .map_or_else(String::new, |reason| format!(" Dim: {reason}"));
        format!(
            "{}: about {} estimated reclaimable bytes.{dim}",
            rule.rule,
            chart_bytes(figure)
        )
    };
    let tips: Vec<TipContent> = chart_tips(&tiles, &model.cleanup_book);
    let label: String = format!(
        "Estimated reclaimable bytes by rule, tiles: {}",
        tiles
            .iter()
            .map(|(rule, figure)| describe(rule, *figure))
            .collect::<Vec<String>>()
            .join(" ")
    );
    let names: Vec<String> = tiles.iter().map(|(rule, _)| rule.rule.clone()).collect();
    let selector: Entity<AppModel> = model_entity.clone();
    let chart_names: Vec<String> = names.clone();
    let chart = LedChart::new(field, labels, "cleanup-reclaim-chart", label)
        .tips(tips)
        .on_select(move |index, _, app| {
            if let Some(rule) = chart_names.get(index).cloned() {
                selector.update(app, |model, cx| {
                    model.cleanup_book.selected = Some(rule);
                    cx.notify();
                });
            }
        });
    let key: AnyElement = chart_key(&tiles, names, model_entity, model);
    Some(
        v_flex()
            .id("cleanup-reclaim")
            .test_support()
            .gap(tokens::SPACE_2)
            .child(
                div()
                    .text_size(tokens::TEXT_DATA)
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("Estimated reclaimable bytes by rule (estimate)"),
            )
            .child(chart)
            .child(caption(
                "cleanup-reclaim-scale",
                format!(
                    "{} These estimates include only fully measured units with no refusal. Dim tiles show potential savings for rules that cannot run in this build. The folder legend excludes blocked rules.",
                    scale_caption(per_cell, total)
                ),
                tokens,
            ))
            .child(key)
            .into_any_element(),
    )
}

/// The selection checkbox of a rule for the approval queue (`DESIGN.md`
/// §7, "Approval queue").
fn queue_checkbox(rule: &str, model_entity: &Entity<AppModel>, model: &AppModel) -> AnyElement {
    let checked: bool = model.cleanup_book.queue.selection.contains(rule);
    let toggler: Entity<AppModel> = model_entity.clone();
    let owned: String = rule.to_owned();
    let id: String = format!("cleanup-queue-{rule}");
    h_flex()
        .id(SharedString::from(id.clone()))
        .test_support()
        .aria_label(format!(
            "Select {rule} for review ({})",
            if checked { "checked" } else { "not checked" }
        ))
        .child(Revealed::new(
            format!("{id}-box"),
            Checkbox::new(SharedString::from(format!("{id}-box")))
                .label("Select for review")
                .checked(checked)
                .on_click(move |_, _, cx| {
                    toggler.update(cx, |model, cx| {
                        model.cleanup_book.queue.toggle(&owned);
                        cx.notify();
                    });
                }),
        ))
        .into_any_element()
}

/// The control that opens the approval queue of the selected rules.
fn queue_control(model_entity: &Entity<AppModel>, model: &AppModel, tokens: &Tokens) -> AnyElement {
    // The rules that the queue opens: the selected rules of the shown
    // inspection that have a plan.
    let count: usize = match &model.cleanup {
        Loadable::Ready(snapshot) | Loadable::Stale(snapshot) => snapshot
            .rules
            .iter()
            .filter(|rule| {
                rule.plan.is_some_and(|kind| kind != PlanKind::Worktree)
                    && model.cleanup_book.queue.selection.contains(&rule.rule)
            })
            .count(),
        _ => 0,
    };
    let blocked: bool = model.cleanup_book.dialog.is_some() || model.cleanup_book.queue.is_open();
    let opener: Entity<AppModel> = model_entity.clone();
    h_flex()
        .gap(tokens::SPACE_2)
        .items_center()
        .flex_wrap()
        .child(
            ActionButton::new(
                "cleanup-queue-review",
                if count == 1 {
                    "Review 1 plan…".to_owned()
                } else {
                    format!("Review {count} plans…")
                },
            )
            .variant(ButtonVariant::Secondary)
            .disabled(count == 0 || blocked)
            .on_click(move |_, window, cx| {
                open_queue(&opener, window, cx);
            }),
        )
        .child(caption(
            "cleanup-queue-caption",
            "Select rules with their checkboxes. Each plan of the queue has its own decision; nothing is applied as a group.",
            tokens,
        ))
        .into_any_element()
}

/// The text of the expiry of a plan.
fn expiry_text(proposal: &CleanupProposal, now: SystemTime) -> String {
    until(proposal.expires_at, now)
        .map_or_else(|| "expired".to_owned(), |left| format!("expires {left}"))
}

/// The status text and the decision buttons of one row of the approval
/// queue.
fn queue_decisions(
    model: &Entity<AppModel>,
    index: usize,
    row: &QueueRow,
    now: SystemTime,
    slot: &SlotState,
) -> (String, Vec<AnyElement>) {
    let button =
        |id: &str,
         label: &str,
         variant: ButtonVariant,
         run: fn(&mut AppModel, usize, &mut gpui_kit::Context<AppModel>)| {
            let model: Entity<AppModel> = model.clone();
            ActionButton::new(
                SharedString::from(format!("{id}-{index}")),
                label.to_owned(),
            )
            .variant(variant)
            .fit()
            .on_click(move |_, _, cx| {
                model.update(cx, |model, cx| run(model, index, cx));
            })
            .into_any_element()
        };
    match &row.state {
        QueueRowState::Waiting => ("Waits for its plan.".to_owned(), Vec::new()),
        QueueRowState::Preparing => ("The plan is made now.".to_owned(), Vec::new()),
        QueueRowState::Failed(state) => (
            format!("No plan: {}", state.sentence(std::time::Instant::now())),
            Vec::new(),
        ),
        QueueRowState::Sent => (
            slot.sentence.clone().map_or_else(
                || "Applied.".to_owned(),
                |sentence| format!("Applied: {sentence}"),
            ),
            Vec::new(),
        ),
        QueueRowState::Dismissed => ("Dismissed. Nothing is recorded.".to_owned(), Vec::new()),
        QueueRowState::Ready(proposal) if !proposal.has_targets() => (
            "The plan has no target.".to_owned(),
            vec![button(
                "queue-dismiss",
                "Dismiss",
                ButtonVariant::Secondary,
                AppModel::dismiss_queue_row,
            )],
        ),
        QueueRowState::Ready(proposal) if proposal.expired(now) => (
            "The plan expired. The agent refuses an expired plan.".to_owned(),
            vec![
                button(
                    "queue-dismiss",
                    "Dismiss",
                    ButtonVariant::Secondary,
                    AppModel::dismiss_queue_row,
                ),
                button(
                    "queue-again",
                    "Make again",
                    ButtonVariant::Secondary,
                    AppModel::renew_queue_row,
                ),
            ],
        ),
        QueueRowState::Ready(_) if slot.busy => (
            "The last request of this rule still waits, so Apply is off until it ends.".to_owned(),
            vec![button(
                "queue-dismiss",
                "Dismiss",
                ButtonVariant::Secondary,
                AppModel::dismiss_queue_row,
            )],
        ),
        QueueRowState::Ready(proposal) => (
            format!(
                "{} targets, {} (an estimate), {}. {}",
                proposal.target_count,
                proposal
                    .estimate
                    .map_or_else(|| "no estimate".to_owned(), bytes_label),
                expiry_text(proposal, now),
                proposal.consequence
            ),
            vec![
                button(
                    "queue-dismiss",
                    "Dismiss",
                    ButtonVariant::Secondary,
                    AppModel::dismiss_queue_row,
                ),
                button(
                    "queue-apply",
                    &apply_label(proposal),
                    ButtonVariant::Danger,
                    AppModel::apply_queue_row,
                ),
            ],
        ),
    }
}

/// The number of targets that a queue row lists.
const QUEUE_TARGETS: usize = 5;

/// The state of the slot of the rule of a queue row.
struct SlotState {
    /// Whether the last request of the rule still waits.
    busy: bool,
    /// The sentence of the last action of the rule, when it has one.
    sentence: Option<String>,
}

/// One row of the approval queue: its facts and its decision row.
fn queue_row(
    model: &Entity<AppModel>,
    index: usize,
    row: &QueueRow,
    now: SystemTime,
    mono: &SharedString,
    tokens: &Tokens,
    app: &AppModel,
) -> AnyElement {
    let rule_slot: Slot = Slot::Cleanup(row.rule.clone());
    let slot = SlotState {
        busy: app.actions.is_busy(&rule_slot),
        sentence: app
            .actions
            .state(&rule_slot)
            .map(|state| state.sentence(std::time::Instant::now())),
    };
    let (status, decisions) = queue_decisions(model, index, row, now, &slot);
    // The first targets of a ready plan, so that the decision names what
    // it removes.
    let targets: Vec<String> = match &row.state {
        QueueRowState::Ready(proposal) => {
            let mut lines: Vec<String> = proposal
                .targets
                .iter()
                .take(QUEUE_TARGETS)
                .map(|target| target.path.clone())
                .collect();
            if proposal.target_count > QUEUE_TARGETS {
                lines.push(format!(
                    "and {} more targets",
                    proposal.target_count - QUEUE_TARGETS
                ));
            }
            lines
        }
        _ => Vec::new(),
    };
    v_flex()
        .id(SharedString::from(format!("queue-row-{index}")))
        .test_support()
        .aria_label(format!("{}: {status}", row.rule))
        .gap(tokens::SPACE_1)
        .pb(tokens::SPACE_2)
        .child(
            h_flex()
                .gap(tokens::SPACE_2)
                .items_center()
                .child(MonoTag::new(
                    format!("queue-rule-{index}"),
                    row.rule.clone(),
                ))
                .child(div().text_size(tokens::TEXT_CAPTION).child(match row.kind {
                    PlanKind::Evict => "Permanent removal",
                    PlanKind::Owner => "Command of the producer",
                    PlanKind::Trash => "Move to the Trash",
                    PlanKind::Worktree => "Move a worktree to the Trash",
                })),
        )
        .child(
            div()
                .font_family(mono.clone())
                .text_size(tokens::TEXT_CAPTION)
                .text_color(to_hsla(tokens.muted_foreground))
                .child(status),
        )
        .children(targets.into_iter().map(|line| {
            div()
                .font_family(mono.clone())
                .text_size(tokens::TEXT_CAPTION)
                .child(line)
        }))
        .children((!decisions.is_empty()).then(|| footer(decisions)))
        .into_any_element()
}

/// Opens the approval queue of the selected rules (`DESIGN.md` §7,
/// "Approval queue"): one plan for each rule, made one after the other on a
/// background thread, each with its own decision. A close cancels the
/// preparation and records nothing.
pub fn open_queue(model: &Entity<AppModel>, window: &mut Window, cx: &mut App) {
    if model.update(cx, AppModel::review_queue) {
        open_queue_dialog(model, window, cx);
    }
}

/// Opens the dialog of the approval queue that is open in `model`.
pub fn open_queue_dialog(model: &Entity<AppModel>, window: &mut Window, cx: &mut App) {
    let model: Entity<AppModel> = model.clone();
    window.open_dialog(cx, move |dialog: Dialog, _window, cx| {
        let tokens: &Tokens = Tokens::for_dark(cx.theme().is_dark());
        let mono: SharedString = cx.theme().mono_font_family.clone();
        let now: SystemTime = SystemTime::now();
        let close_model: Entity<AppModel> = model.clone();
        let app: &AppModel = model.read(cx);
        let rows: Vec<AnyElement> = app
            .cleanup_book
            .queue
            .rows()
            .into_iter()
            .map(|(index, row)| queue_row(&model, index, row, now, &mono, tokens, app))
            .collect();
        let closer: Entity<AppModel> = model.clone();
        dialog
            .title("Plans to review")
            .overlay_closable(false)
            .close_button(false)
            .on_close(move |_, _, cx| {
                close_model.update(cx, AppModel::close_queue);
            })
            .child(
                v_flex()
                    .id("cleanup-queue")
                    .test_support()
                    .role(Role::List)
                    .aria_label("Plans to review")
                    .gap(tokens::SPACE_2)
                    .child(caption(
                        "queue-intro",
                        "The highest risk comes first. Each plan has its own decision; nothing is applied as a group.",
                        tokens,
                    ))
                    .children(rows),
            )
            .footer(footer(vec![
                ActionButton::new("queue-close", "Close")
                    .variant(ButtonVariant::Secondary)
                    .fit()
                    .on_click(move |_, window, cx| {
                        closer.update(cx, AppModel::close_queue);
                        window.close_dialog(cx);
                    })
                    .into_any_element(),
            ]))
    });
}

/// The text filter of the cleanup browser and its watch, which copies the
/// text to the state of the browser.
pub fn filter_input<V: 'static>(
    model: &Entity<AppModel>,
    window: &mut Window,
    cx: &mut gpui_kit::Context<V>,
) -> (Entity<InputState>, gpui_kit::Subscription) {
    use gpui_kit::AppContext as _;
    let input: Entity<InputState> = cx.new(|cx| {
        InputState::new(window, cx).placeholder("Filter by path, rule, layout, or project")
    });
    let model: Entity<AppModel> = model.clone();
    let watch = cx.subscribe(&input, move |_, input, event: &InputEvent, cx| {
        if matches!(event, InputEvent::Change) {
            let text: String = input.read(cx).value().to_string();
            model.update(cx, |model, cx| {
                model.cleanup_book.browser.filter = text;
                cx.notify();
            });
        }
    });
    (input, watch)
}

/// The choices of a segmented control of the browser.
fn browser_segments(id: &str, labels: &[&'static str]) -> Vec<(SharedString, SharedString)> {
    labels
        .iter()
        .enumerate()
        .map(|(index, label)| {
            (
                SharedString::from(format!("{id}-{index}")),
                SharedString::from(*label),
            )
        })
        .collect()
}

const GROUPS: [(BrowserGroup, &str); 3] = [
    (BrowserGroup::Rule, "Rule"),
    (BrowserGroup::Project, "Project"),
    (BrowserGroup::Class, "Class"),
];

const SORTS: [(BrowserSort, &str); 3] = [
    (BrowserSort::Reclaim, "Reclaim figure"),
    (BrowserSort::Age, "Age"),
    (BrowserSort::Name, "Name"),
];

/// The group and the sort controls of the browser.
fn browser_controls(
    model_entity: &Entity<AppModel>,
    model: &AppModel,
    tokens: &Tokens,
) -> AnyElement {
    let state: &BrowserState = &model.cleanup_book.browser;
    let grouper: Entity<AppModel> = model_entity.clone();
    let sorter: Entity<AppModel> = model_entity.clone();
    let label = |text: &'static str| {
        div()
            .text_size(tokens::TEXT_DATA)
            .text_color(to_hsla(tokens.muted_foreground))
            .child(text)
    };
    h_flex()
        .gap(tokens::SPACE_3)
        .items_center()
        .flex_wrap()
        .child(label("Group"))
        .child(
            SegmentedControl::new(
                "cleanup-browser-group",
                "Group the units by",
                browser_segments("cleanup-browser-group", &GROUPS.map(|(_, label)| label)),
                GROUPS
                    .iter()
                    .position(|(group, _)| *group == state.group)
                    .unwrap_or(0),
            )
            .track(to_hsla(tokens.surface_inset))
            .on_change(move |index, _, cx| {
                if let Some((group, _)) = GROUPS.get(index) {
                    let group: BrowserGroup = *group;
                    grouper.update(cx, |model, cx| {
                        model.cleanup_book.browser.group = group;
                        cx.notify();
                    });
                }
            }),
        )
        .child(label("Sort"))
        .child(
            SegmentedControl::new(
                "cleanup-browser-sort",
                "Sort the units by",
                browser_segments("cleanup-browser-sort", &SORTS.map(|(_, label)| label)),
                SORTS
                    .iter()
                    .position(|(sort, _)| *sort == state.sort)
                    .unwrap_or(0),
            )
            .track(to_hsla(tokens.surface_inset))
            .on_change(move |index, _, cx| {
                if let Some((sort, _)) = SORTS.get(index) {
                    let sort: BrowserSort = *sort;
                    sorter.update(cx, |model, cx| {
                        model.cleanup_book.browser.sort = sort;
                        cx.notify();
                    });
                }
            }),
        )
        .into_any_element()
}

/// The detail of one unit of the browser: its facts and the ten
/// predicates.
fn browser_detail(
    row: &BrowserRow<'_>,
    mono: &SharedString,
    now: SystemTime,
    tokens: &Tokens,
) -> AnyElement {
    let facts = &row.unit.facts;
    let mut lines: Vec<(String, String)> = vec![
        ("Path".to_owned(), row.unit.path.clone()),
        ("Rule".to_owned(), row.rule.rule.clone()),
        (
            "Layout".to_owned(),
            facts
                .layout
                .clone()
                .unwrap_or_else(|| "not given by the inspection".to_owned()),
        ),
        (
            "Project".to_owned(),
            facts.project.clone().unwrap_or_else(|| "none".to_owned()),
        ),
        (
            "Class of regret".to_owned(),
            facts
                .class
                .map_or_else(|| "not known".to_owned(), |class| class.name().to_owned()),
        ),
        ("Reclaim figure".to_owned(), unit_size(row.unit)),
    ];
    if let Some(days) = facts.last_activity.and_then(|time| age_days(time, now)) {
        lines.push(("Last activity".to_owned(), format!("{days} days ago")));
    }
    if let Some(reason) = &row.unit.reason {
        lines.push(("Refusals".to_owned(), reason.clone()));
    }
    for (label, result) in predicates(row.unit) {
        lines.push((label.to_owned(), result));
    }
    inset(
        v_flex()
            .gap(tokens::SPACE_1)
            .children(lines.into_iter().map(|(label, value)| {
                h_flex()
                    .gap(tokens::SPACE_2)
                    .min_w_0()
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_size(tokens::TEXT_CAPTION)
                            .text_color(to_hsla(tokens.muted_foreground))
                            .child(label),
                    )
                    .child(
                        div()
                            .min_w_0()
                            .font_family(mono.clone())
                            .text_size(tokens::TEXT_CAPTION)
                            .child(value),
                    )
            })),
        tokens,
    )
}

/// The elements of one row of the browser: the row, its refusal, and its
/// detail when it is open.
fn browser_row(
    row: &BrowserRow<'_>,
    (group_index, row_index): (usize, usize),
    state: &BrowserState,
    model_entity: &Entity<AppModel>,
    mono: &SharedString,
    now: SystemTime,
    tokens: &Tokens,
) -> Vec<AnyElement> {
    let mut out: Vec<AnyElement> = Vec::new();
    let open: bool = state
        .open
        .as_ref()
        .is_some_and(|(rule, path)| *rule == row.rule.rule && *path == row.unit.path);
    let opener: Entity<AppModel> = model_entity.clone();
    let key: (String, String) = (row.rule.rule.clone(), row.unit.path.clone());
    let class: &str = row
        .unit
        .facts
        .class
        .map_or("class not known", |class| class.name());
    let refused: Option<String> = row
        .unit
        .reason
        .as_ref()
        .map(|reason| format!("Not eligible now: {reason}"));
    out.push(
        h_flex()
            .child(
                ActionButton::new(
                    SharedString::from(format!("cleanup-browser-row-{group_index}-{row_index}")),
                    format!(
                        "{}   {}   {class}   {}",
                        row.unit.path,
                        row.rule.rule,
                        unit_size(row.unit)
                    ),
                )
                .variant(if open {
                    ButtonVariant::Secondary
                } else {
                    ButtonVariant::Quiet
                })
                .fit()
                .accessible_label(format!(
                    "{}, rule {}, class {class}, {}{}",
                    row.unit.path,
                    row.rule.rule,
                    unit_size(row.unit),
                    refused
                        .as_deref()
                        .map_or_else(String::new, |text| format!(". {text}"))
                ))
                .on_click(move |_, _, cx| {
                    let key: (String, String) = key.clone();
                    opener.update(cx, |model, cx| {
                        let browser = &mut model.cleanup_book.browser;
                        browser.open = if browser.open.as_ref() == Some(&key) {
                            None
                        } else {
                            Some(key)
                        };
                        cx.notify();
                    });
                }),
            )
            .into_any_element(),
    );
    if let Some(text) = refused {
        out.push(
            div()
                .pl(tokens::SPACE_3)
                .text_size(tokens::TEXT_CAPTION)
                .text_color(to_hsla(tokens.warning))
                .child(text)
                .into_any_element(),
        );
    }
    if open {
        out.push(browser_detail(row, mono, now, tokens));
    }
    out
}

/// The cleanup browser (`DESIGN.md`, "Cleanup browser"): each unit of each
/// rule of the inspection in one list, with the group, the sort, the text
/// filter, and the detail of the unit that is open.
fn browser_card(
    snapshot: &CleanupSnapshot,
    model_entity: &Entity<AppModel>,
    model: &AppModel,
    filter: Option<&Entity<InputState>>,
    mono: &SharedString,
    now: SystemTime,
    tokens: &Tokens,
) -> AnyElement {
    let state: &BrowserState = &model.cleanup_book.browser;
    let view: BrowserView<'_> = browse(snapshot, state);
    let mut body = v_flex()
        .id("cleanup-browser")
        .test_support()
        .role(Role::List)
        .aria_label(format!(
            "Units of all rules: {} match, {} shown",
            view.matched, view.shown
        ))
        .gap(tokens::SPACE_2)
        .child(
            div()
                .text_size(tokens::TEXT_DATA)
                .font_weight(FontWeight::SEMIBOLD)
                .child("Units of all rules"),
        )
        .child(browser_controls(model_entity, model, tokens))
        .children(filter.map(|filter| {
            div().w_full().child(Revealed::new(
                "cleanup-browser-filter",
                Input::new(filter).cleanable(true),
            ))
        }));
    if view.groups.is_empty() {
        body = body.child(caption(
            "cleanup-browser-empty",
            "No unit matches the filter.",
            tokens,
        ));
    }
    for (group_index, group) in view.groups.iter().enumerate() {
        body = body.child(
            div()
                .id(SharedString::from(format!(
                    "cleanup-browser-group-{group_index}"
                )))
                .pt(tokens::SPACE_1)
                .text_size(tokens::TEXT_DATA)
                .font_weight(FontWeight::SEMIBOLD)
                .child(format!("{} ({})", group.title, group.matched)),
        );
        for (row_index, row) in group.rows.iter().enumerate() {
            body = body.children(browser_row(
                row,
                (group_index, row_index),
                state,
                model_entity,
                mono,
                now,
                tokens,
            ));
        }
    }
    let unlisted: usize = snapshot.rules.iter().map(|rule| rule.units_omitted).sum();
    if unlisted > 0 {
        body = body.child(caption(
            "cleanup-browser-unlisted",
            format!(
                "{unlisted} more units are not in the inspection lists, so this list and its counts do not have them."
            ),
            tokens,
        ));
    }
    if view.matched > view.shown {
        body = body.child(caption(
            "cleanup-browser-more",
            format!(
                "{} more units match; narrow the filter to see them.",
                view.matched - view.shown
            ),
            tokens,
        ));
    }
    body.into_any_element()
}

#[expect(
    clippy::too_many_arguments,
    reason = "the body of the section takes the inputs of each of its cards"
)]
fn rules_body(
    snapshot: &CleanupSnapshot,
    model_entity: &Entity<AppModel>,
    model: &AppModel,
    filter: Option<&Entity<InputState>>,
    mono: &SharedString,
    now: SystemTime,
    dark: bool,
    tokens: &Tokens,
) -> AnyElement {
    v_flex()
        .id("cleanup-rules")
        .test_support()
        .aria_label(format!("{} cleanup rules", snapshot.rules.len()))
        .child(if matches!(model.cleanup, Loadable::Stale(_)) {
            caption("cleanup-outdated", "This inspection is out of date. Inspect again to update the estimates.", tokens)
        } else {
            v_flex().children(reclaim_chart(snapshot, model_entity, model, dark, tokens)).into_any_element()
        })
        .child(queue_control(model_entity, model, tokens))
        .children(
            snapshot
                .rules
                .iter()
                .map(|rule| rule_block(rule, model_entity, model, mono, tokens)),
        )
        .children(super::projects::projects_block(
            snapshot.projects.as_ref(),
            mono,
            tokens,
        ))
        .child(browser_card(
            snapshot,
            model_entity,
            model,
            filter,
            mono,
            now,
            tokens,
        ))
        .child(caption(
            "cleanup-provenance",
            format!(
                "Inspection of this window, read {}. A size is not a reclaim figure unless it says \"private allocated\"; a move to Trash or a removal shows its observed change in History.",
                ago(snapshot.captured_at, now)
            ),
            tokens,
        ))
        .child(exclusions_block(model_entity, model, mono, tokens))
        .into_any_element()
}

/// The list of the targets of a plan: bounded, a focus stop, and the arrow
/// keys, Page Up, Page Down, Space, Home, and End scroll it.
fn target_list(
    proposal: &CleanupProposal,
    scroll: &ScrollHandle,
    focus: &FocusHandle,
    mono: &SharedString,
    tokens: &Tokens,
) -> AnyElement {
    let key_scroll: ScrollHandle = scroll.clone();
    let mut list = div()
        .id("confirm-targets")
        .role(Role::List)
        .test_support()
        .aria_label(format!(
            "{} bound targets. The arrow keys, Page Up, Page Down, Space, Home, and End scroll the list.",
            proposal.target_count
        ))
        .track_focus(focus)
        .track_scroll(scroll)
        .overflow_y_scroll()
        .max_h(px(TARGET_LIST_HEIGHT))
        .w_full()
        .rounded(tokens::INSET_RADIUS)
        .bg(to_hsla(tokens.inset_tint))
        // A scroll list clips its children, so its ring is its own edge;
        // the edge is always there, so the layout does not move.
        .border_2()
        .border_color(gpui_kit::Hsla::transparent_black())
        .focus_visible(move |style| style.border_color(to_hsla(tokens.brand)))
        .on_key_down(move |event, window, cx| {
            let offset = key_scroll.offset();
            let max: f32 = f32::from(key_scroll.max_offset().y);
            let page: f32 = (TARGET_LIST_HEIGHT - TARGET_ROW_STEP).max(TARGET_ROW_STEP);
            if let Some(y) = list_scroll(
                event.keystroke.key.as_str(),
                f32::from(offset.y),
                max,
                TARGET_ROW_STEP,
                page,
            ) {
                key_scroll.set_offset(point(offset.x, px(y)));
                window.refresh();
                cx.stop_propagation();
            }
        });
    for (index, target) in proposal.targets.iter().enumerate() {
        // A move to the Trash reclaims nothing, so its row has no estimate.
        let estimate: String = if matches!(proposal.kind, PlanKind::Trash | PlanKind::Worktree) {
            "to the Trash, no reclaim".to_owned()
        } else {
            target.estimate.map_or_else(
                || "estimate not known".to_owned(),
                |bytes| format!("about {}", bytes_label(bytes)),
            )
        };
        let row = h_flex()
            .id(SharedString::from(format!("confirm-target-{index}")))
            .role(Role::ListItem)
            .test_support()
            .aria_label(format!("{}: {estimate}", target.path))
            .px(tokens::SPACE_2)
            .py(tokens::SPACE_1)
            .gap(tokens::SPACE_2)
            .justify_between()
            .child(
                div()
                    .min_w_0()
                    .font_family(mono.clone())
                    .text_size(tokens::TEXT_CAPTION)
                    .child(target.path.clone()),
            )
            .child(
                div()
                    .flex_none()
                    .font_family(mono.clone())
                    .text_size(tokens::TEXT_CAPTION)
                    .text_color(to_hsla(tokens.muted_foreground))
                    .child(estimate),
            );
        list = list.child(path_row(
            format!("confirm-target-{index}"),
            row,
            PathBuf::from(&target.path),
        ));
    }
    if proposal.target_count > proposal.targets.len() {
        list = list.child(
            div()
                .px(tokens::SPACE_2)
                .py(tokens::SPACE_1)
                .text_size(tokens::TEXT_CAPTION)
                .text_color(to_hsla(tokens.muted_foreground))
                .child(format!(
                    "And {} more targets that the plan binds.",
                    proposal.target_count - proposal.targets.len()
                )),
        );
    }
    list.into_any_element()
}

/// The object sentence of a plan.
#[must_use]
pub fn plan_object(proposal: &CleanupProposal) -> String {
    let count: usize = proposal.target_count;
    let entries: &str = if count == 1 { "entry" } else { "entries" };
    match proposal.kind {
        PlanKind::Evict => format!(
            "The plan of {} binds {count} {entries}, each with the identity that the discovery read. The agent checks each entry again before it removes it, and leaves out an entry that changed.",
            proposal.rule
        ),
        PlanKind::Owner => format!(
            "The plan of {} binds one command of its producer on the scope below. The agent makes the command again from the rule and checks the executable and the scope before it starts it.",
            proposal.rule
        ),
        PlanKind::Trash if proposal.rule == crate::actions::cleanup::DUPLICATES_PLAN => format!(
            "The Trash plan binds the {count} marked {} of the saved duplicate result, each with a kept copy of the same group. Immediately before each move, the agent reads the copy and its kept copy again in full and moves nothing when either changed.",
            if count == 1 { "copy" } else { "copies" }
        ),
        PlanKind::Trash => format!(
            "The Trash plan binds the {count} selected {entries} of the saved scan, each with the identity that the scan recorded and that the window read again. The agent checks each entry again before it moves it to the Trash, and leaves out an entry that changed."
        ),
        PlanKind::Worktree => "The plan binds one linked Git worktree: its directory, then its record in the repository, each with its identity, and the facts below. Before the first step the agent inspects the worktree again and moves nothing when a fact changed.".to_owned(),
    }
}

/// The label of the apply button of a plan (`DESIGN.md` §4): "Remove" and
/// the count of entries for an eviction, and "Run the command of" and the
/// rule for an owner command.
#[must_use]
pub fn apply_label(proposal: &CleanupProposal) -> String {
    match proposal.kind {
        PlanKind::Evict if proposal.target_count == 1 => "Remove 1 entry".to_owned(),
        PlanKind::Evict => format!("Remove {} entries", proposal.target_count),
        PlanKind::Owner => format!("Run the command of {}", proposal.rule),
        PlanKind::Trash if proposal.target_count == 1 => "Move 1 entry to the Trash".to_owned(),
        PlanKind::Trash => format!("Move {} entries to the Trash", proposal.target_count),
        PlanKind::Worktree => "Move the worktree to the Trash".to_owned(),
    }
}

/// The exact command, its environment, and its effect, for an owner plan.
fn owner_lines(
    proposal: &CleanupProposal,
    mono: &SharedString,
    tokens: &Tokens,
) -> Vec<AnyElement> {
    let Some(owner) = &proposal.owner else {
        return Vec::new();
    };
    let mut lines = v_flex().gap(tokens::SPACE_1).child(
        div()
            .id("confirm-command")
            .test_support()
            .aria_label(format!("Exact command ({}): {}", owner.kind, owner.command))
            .font_family(mono.clone())
            .text_size(tokens::TEXT_CAPTION)
            .child(owner.command.clone()),
    );
    for entry in &owner.environment {
        lines = lines.child(
            div()
                .font_family(mono.clone())
                .text_size(tokens::TEXT_OVERLINE)
                .text_color(to_hsla(tokens.muted_foreground))
                .child(entry.clone()),
        );
    }
    vec![
        inset(lines, tokens),
        body_line(
            "confirm-effect",
            format!("Effect: {} {}", owner.effect, owner.consequence),
            false,
            tokens,
        ),
    ]
}

/// The entries that a plan leaves out, with their reasons (`DESIGN.md`
/// §7): at most eight lines, and the count of all of them.
fn omitted_lines(
    proposal: &CleanupProposal,
    mono: &SharedString,
    tokens: &Tokens,
) -> Vec<AnyElement> {
    if proposal.omitted_count == 0 {
        return Vec::new();
    }
    let mut omitted = v_flex().gap(tokens::SPACE_1);
    for (index, (path, reason)) in proposal.omitted.iter().take(8).enumerate() {
        let text: String = format!("{path}  {reason}");
        omitted = omitted.child(
            div()
                .id(SharedString::from(format!("confirm-omitted-{index}")))
                .test_support()
                .aria_label(text.clone())
                .font_family(mono.clone())
                .text_size(tokens::TEXT_OVERLINE)
                .text_color(to_hsla(tokens.muted_foreground))
                .child(text),
        );
    }
    vec![
        caption(
            "confirm-omitted",
            format!(
                "Left out of the plan: {} entries. The agent does not touch them.",
                proposal.omitted_count
            ),
            tokens,
        ),
        omitted.into_any_element(),
    ]
}

/// The estimate line of a plan: the statement of a move to the Trash, or
/// the estimated reclaimable bytes with the statement of the plan builder.
fn estimate_text(proposal: &CleanupProposal) -> String {
    match proposal.estimate {
        // A move to the Trash is not reclaimed capacity.
        _ if matches!(proposal.kind, PlanKind::Trash | PlanKind::Worktree) => {
            proposal.estimate_statement.clone()
        }
        Some(bytes) => format!(
            "Estimated reclaimable bytes: about {}. {} After the operation, this rule shows the removal that the executor verified and the observed capacity change.",
            bytes_label(bytes),
            proposal.estimate_statement
        ),
        None => format!(
            "Estimated reclaimable bytes: not known. {}",
            proposal.estimate_statement
        ),
    }
}

/// The body of a plan dialog. `confirmation` is the second confirmation
/// of a worktree plan with work, which follows the list of the work.
fn plan_body(
    proposal: &CleanupProposal,
    (now, confirmation): (SystemTime, Option<AnyElement>),
    (scroll, focus): (&ScrollHandle, &FocusHandle),
    work_list: (&ScrollHandle, &FocusHandle),
    mono: &SharedString,
    tokens: &Tokens,
) -> AnyElement {
    let estimate: String = estimate_text(proposal);
    let mut body = v_flex()
        .gap(tokens::SPACE_2)
        .child(body_line(
            "confirm-object",
            plan_object(proposal),
            false,
            tokens,
        ))
        .children(
            proposal
                .worktree
                .as_ref()
                .map(|worktree| worktree_head(worktree, tokens)),
        )
        .child(target_list(proposal, scroll, focus, mono, tokens))
        .children(
            proposal
                .worktree
                .as_ref()
                .map(|worktree| worktree_work(worktree, work_list, mono, tokens)),
        )
        .children(confirmation)
        .child(caption("confirm-estimate", estimate, tokens))
        .children(proposal.plan_id.as_ref().map(|plan_id| {
            fact_with_copy(
                "confirm-plan-id",
                "Plan",
                plan_id.clone(),
                "plan ID",
                mono,
                tokens,
            )
        }))
        .children(proposal.digest.as_ref().map(|digest| {
            fact_with_copy(
                "confirm-plan-digest",
                "Plan digest",
                digest.clone(),
                "plan digest",
                mono,
                tokens,
            )
        }))
        .children(owner_lines(proposal, mono, tokens));
    for (index, warning) in proposal.warnings.iter().enumerate() {
        body = body.child(
            div()
                .id(SharedString::from(format!("confirm-warning-{index}")))
                .test_support()
                .aria_label(format!("Warning: {warning}"))
                .text_size(tokens::TEXT_DATA)
                .text_color(to_hsla(tokens.warning))
                .child(format!("Warning: {warning}")),
        );
    }
    body = body.children(omitted_lines(proposal, mono, tokens));
    body.child(body_line(
        "confirm-consequence",
        if proposal.permanent {
            format!("Permanent deletion. {}", proposal.consequence)
        } else {
            proposal.consequence.clone()
        },
        false,
        tokens,
    ))
    .children(proposal.clear.then(|| {
        div()
            .id("confirm-clear")
            .test_support()
            .aria_label(CLEAR_LINE)
            .text_size(tokens::TEXT_DATA)
            .text_color(to_hsla(tokens.warning))
            .child(CLEAR_LINE)
    }))
    .child(caption(
        "confirm-expiry",
        until(proposal.expires_at, now).map_or_else(
            || "The plan expires now.".to_owned(),
            |left| format!("The plan expires {left}."),
        ),
        tokens,
    ))
    .into_any_element()
}

/// The branch, the verdict, and the facts of a worktree plan.
fn worktree_head(worktree: &WorktreeConfirmation, tokens: &Tokens) -> AnyElement {
    let verdict: &str = match worktree.verdict.as_str() {
        "has_work" => "Work seen: the worktree has changes or files that exist only in it.",
        "no_work_seen" => "No work seen: each fact is known, and none shows work.",
        _ => "The work of the worktree is not known.",
    };
    let mut facts = v_flex().gap(tokens::SPACE_1);
    for (index, fact) in worktree.facts.iter().enumerate() {
        facts = facts.child(
            div()
                .id(SharedString::from(format!("confirm-worktree-fact-{index}")))
                .test_support()
                .aria_label(fact.clone())
                .text_size(tokens::TEXT_CAPTION)
                .text_color(to_hsla(tokens.muted_foreground))
                .child(fact.clone()),
        );
    }
    v_flex()
        .gap(tokens::SPACE_1)
        .child(
            h_flex()
                .gap(tokens::SPACE_2)
                .items_center()
                .child(
                    div()
                        .text_size(tokens::TEXT_DATA)
                        .text_color(to_hsla(tokens.muted_foreground))
                        .child("Branch"),
                )
                .child(MonoTag::new(
                    "confirm-worktree-branch",
                    worktree.branch.clone(),
                )),
        )
        .child(body_line(
            "confirm-worktree-verdict",
            verdict,
            false,
            tokens,
        ))
        .child(inset(facts, tokens))
        .child(caption("confirm-worktree-kept", WORKTREE_KEPT, tokens))
        .into_any_element()
}

/// The work items of a worktree plan with work: each changed tracked file
/// and each file that Git does not track, in a bounded list that scrolls,
/// and the count of the entries that Git ignores. A plan with no work seen
/// names only the ignored entries.
fn worktree_work(
    worktree: &WorktreeConfirmation,
    (scroll, focus): (&ScrollHandle, &FocusHandle),
    mono: &SharedString,
    tokens: &Tokens,
) -> AnyElement {
    let ignored: String = format!(
        "Entries that Git ignores go to the Trash with the directory: {}.",
        worktree.ignored
    );
    if !worktree.with_work {
        return caption("confirm-worktree-ignored", ignored, tokens);
    }
    let mut list = v_flex()
        .id("confirm-worktree-work")
        .role(Role::List)
        .test_support()
        .aria_label(format!(
            "Work that goes to the Trash: {} changed tracked files and {} files that Git does not track. The arrow keys, Page Up, Page Down, Space, Home, and End scroll the list.",
            worktree.changed.len(),
            worktree.untracked.len()
        ))
        .track_focus(focus)
        .track_scroll(scroll)
        .max_h(px(TARGET_LIST_HEIGHT))
        .overflow_y_scroll()
        .gap(tokens::SPACE_1)
        // The edge is always there, so the ring does not move the layout.
        .border_2()
        .border_color(gpui_kit::Hsla::transparent_black())
        .focus_visible(move |style| style.border_color(to_hsla(tokens.brand)))
        .on_key_down({
            let key_scroll: ScrollHandle = scroll.clone();
            move |event, window, cx| {
                let offset = key_scroll.offset();
                let max: f32 = f32::from(key_scroll.max_offset().y);
                let page: f32 = (TARGET_LIST_HEIGHT - TARGET_ROW_STEP).max(TARGET_ROW_STEP);
                if let Some(y) = list_scroll(
                    event.keystroke.key.as_str(),
                    f32::from(offset.y),
                    max,
                    TARGET_ROW_STEP,
                    page,
                ) {
                    key_scroll.set_offset(point(offset.x, px(y)));
                    window.refresh();
                    cx.stop_propagation();
                }
            }
        });
    for (index, (kind, path)) in worktree
        .changed
        .iter()
        .map(|path| ("changed", path))
        .chain(worktree.untracked.iter().map(|path| ("not tracked", path)))
        .enumerate()
    {
        let text: String = format!("{kind}  {path}");
        list = list.child(
            div()
                .id(SharedString::from(format!("confirm-worktree-item-{index}")))
                .role(Role::ListItem)
                .test_support()
                .aria_label(text.clone())
                .font_family(mono.clone())
                .text_size(tokens::TEXT_CAPTION)
                .child(text),
        );
    }
    v_flex()
        .gap(tokens::SPACE_1)
        .child(body_line(
            "confirm-worktree-work-title",
            "The work below exists only in this worktree. It goes to the Trash with the directory; staged content that differs from these files is lost.",
            false,
            tokens,
        ))
        .child(inset(list, tokens))
        .child(caption("confirm-worktree-ignored", ignored, tokens))
        .into_any_element()
}

/// The second confirmation of a worktree plan with work: the apply button
/// stays off until the user checks it.
fn work_confirmation(model: &Entity<AppModel>, confirmed: bool, tokens: &Tokens) -> AnyElement {
    let model: Entity<AppModel> = model.clone();
    let label: &'static str = "I checked the listed work";
    let consequence: &'static str = "It goes to the Trash with the directory, and staged content that differs from it is lost. The apply button stays off until this box is checked.";
    v_flex()
        .gap(tokens::SPACE_1)
        .min_w_0()
        .child(
            h_flex()
                .id("confirm-worktree-work-confirmed")
                .test_support()
                .aria_label(format!(
                    "{label}. {consequence} ({})",
                    if confirmed { "checked" } else { "not checked" }
                ))
                .child(Revealed::new(
                    "confirm-worktree-work-confirmed-box",
                    Checkbox::new("confirm-worktree-work-confirmed-box")
                        .label(label)
                        .checked(confirmed)
                        .on_click(move |value, _, cx| {
                            let value: bool = *value;
                            model.update(cx, |model, cx| model.set_work_confirmed(value, cx));
                        }),
                )),
        )
        .child(caption(
            "confirm-worktree-work-consequence",
            consequence,
            tokens,
        ))
        .into_any_element()
}

/// The apply button of a ready plan: it sends the plan and closes the
/// dialog. `disabled` is true while a second confirmation is missing.
fn apply_button(
    proposal: &Arc<CleanupProposal>,
    model: &Entity<AppModel>,
    disabled: bool,
) -> AnyElement {
    let action = Action::Clean {
        proposal: Arc::clone(proposal),
    };
    let sender: Entity<AppModel> = model.clone();
    ActionButton::new("confirm-ok", apply_label(proposal))
        .variant(ButtonVariant::Secondary)
        .fit()
        .disabled(disabled)
        .on_click(move |_, window, cx| {
            let action = action.clone();
            sender.update(cx, |model, cx| model.run_action(action, cx));
            window.close_dialog(cx);
        })
        .into_any_element()
}

fn cancel_button(model: Entity<AppModel>) -> AnyElement {
    ActionButton::new("confirm-cancel", "Cancel")
        .first_stop()
        .variant(ButtonVariant::Secondary)
        .fit()
        .on_click(move |_, window, cx| {
            model.update(cx, AppModel::close_cleanup);
            window.close_dialog(cx);
        })
        .into_any_element()
}

/// The texts of the plan dialog that name where the plan comes from: the
/// rule, or the selected entries of a Trash plan.
#[derive(Debug, Clone, Copy)]
struct DialogTexts {
    preparing: &'static str,
    empty: &'static str,
    expired: &'static str,
}

impl DialogTexts {
    const fn of(kind: PlanKind) -> Self {
        match kind {
            PlanKind::Trash => Self {
                preparing: "Reading the selected entries again and making the plan. Nothing is recorded yet.",
                empty: "No selected entry is a candidate now, so there is no plan to apply. Nothing was recorded.",
                expired: "The plan expired, so it cannot be sent. Make a new plan from a new reading of the selected entries.",
            },
            PlanKind::Worktree => Self {
                preparing: "Inspecting the worktree again and making the plan. Nothing is recorded yet.",
                empty: "The worktree gives no plan now. Nothing was recorded.",
                expired: "The plan expired, so it cannot be sent. Make a new plan from a new inspection of the worktree.",
            },
            PlanKind::Evict | PlanKind::Owner => Self {
                preparing: "Reading the rule and making the plan. Nothing is recorded yet.",
                empty: "No entry of this rule is a candidate now, so there is no plan to apply. Nothing was recorded.",
                expired: "The plan expired, so it cannot be sent. Make a new plan from a new reading of the rule.",
            },
        }
    }
}

/// Opens the Trash plan of the selected entries of a saved scan
/// (`STOR-13`) in the plan dialog. The window offers no `permanent` plan of
/// scan entries.
pub fn open_trash(
    model: &Entity<AppModel>,
    selection: TrashSelection,
    window: &mut Window,
    cx: &mut App,
) {
    let key: &'static str = selection.source.plan_key();
    model.update(cx, |model, _| model.set_trash_selection(selection));
    open_cleanup(model, key, PlanKind::Trash, window, cx);
}

/// Opens the removal plan of one linked worktree (`WT-03`) in the plan
/// dialog of the worktree rule.
pub fn open_worktree(
    model: &Entity<AppModel>,
    selection: WorktreeSelection,
    window: &mut Window,
    cx: &mut App,
) {
    // The selection is for the dialog that this call opens: while another
    // plan dialog is open, nothing changes.
    if model.read(cx).cleanup_book.open_rule().is_some() {
        return;
    }
    model.update(cx, |model, _| model.set_worktree_selection(selection));
    open_cleanup(
        model,
        svalnir_agent::rules::worktrees::WORKTREE_RULE_ID,
        PlanKind::Worktree,
        window,
        cx,
    );
}

/// Opens the plan dialog of `rule` and makes its plan in the background.
/// The dialog shows the sealed plan; it sends nothing until the apply
/// button is pressed, and it removes that button when the plan expires.
/// While a plan dialog is open, it opens no second one.
pub fn open_cleanup(
    model: &Entity<AppModel>,
    rule: &str,
    kind: PlanKind,
    window: &mut Window,
    cx: &mut App,
) {
    let rule: String = rule.to_owned();
    if !model.update(cx, |model, cx| model.prepare_cleanup(&rule, kind, cx)) {
        return;
    }
    let model: Entity<AppModel> = model.clone();
    let scroll: ScrollHandle = ScrollHandle::new();
    // The list is a focus stop, so that its scroll keys work.
    let focus: FocusHandle = cx.focus_handle().tab_stop(true);
    // The list of the work of a worktree plan scrolls with the same keys.
    let work_scroll: ScrollHandle = ScrollHandle::new();
    let work_focus: FocusHandle = cx.focus_handle().tab_stop(true);
    let texts: DialogTexts = DialogTexts::of(kind);
    let revealer: std::rc::Rc<std::cell::RefCell<Revealer>> = std::rc::Rc::default();
    window.open_dialog(cx, move |dialog: Dialog, window, cx| {
        // The list scrolls to a row in it that gets the focus.
        revealer.borrow_mut().step(&focus, &scroll, window, cx);
        let tokens: &Tokens = Tokens::for_dark(cx.theme().is_dark());
        let mono: SharedString = cx.theme().mono_font_family.clone();
        let now: SystemTime = SystemTime::now();
        let close_model: Entity<AppModel> = model.clone();
        let dialog = dialog
            .title(match kind {
                PlanKind::Trash => "Trash plan of the selected entries".to_owned(),
                PlanKind::Worktree => "Removal plan of a linked worktree".to_owned(),
                PlanKind::Evict | PlanKind::Owner => format!("Plan of {rule}"),
            })
            .overlay_closable(false)
            .close_button(false)
            .on_close(move |_, _, cx| {
                close_model.update(cx, AppModel::close_cleanup);
            });
        let draft: Option<CleanupDraft> = model
            .read(cx)
            .cleanup_book
            .dialog
            .as_ref()
            .filter(|(open, _)| *open == rule)
            .map(|(_, draft)| draft.clone());
        match draft {
            None | Some(CleanupDraft::Preparing) => dialog
                .child(body_line(
                    "confirm-preparing",
                    texts.preparing,
                    true,
                    tokens,
                ))
                .footer(footer(vec![cancel_button(model.clone())])),
            Some(CleanupDraft::Failed(state)) => dialog
                .child(action_status("confirm-failed", &state, tokens))
                .footer(footer(vec![cancel_button(model.clone())])),
            Some(CleanupDraft::Ready(proposal)) if !proposal.has_targets() => dialog
                .child(
                    v_flex()
                        .gap(tokens::SPACE_2)
                        .child(body_line("confirm-empty", texts.empty, false, tokens))
                        .children(omitted_lines(&proposal, &mono, tokens)),
                )
                .footer(footer(vec![cancel_button(model.clone())])),
            Some(CleanupDraft::Ready(proposal)) if proposal.expired(now) => {
                let again: Entity<AppModel> = model.clone();
                let rule: String = rule.clone();
                dialog
                    .child(body_line("confirm-expired", texts.expired, false, tokens))
                    .footer(footer(vec![
                        cancel_button(model.clone()),
                        ActionButton::new("confirm-again", "Make a new plan")
                            .variant(ButtonVariant::Secondary)
                            .fit()
                            .on_click(move |_, _, cx| {
                                again.update(cx, |model, cx| model.renew_cleanup(&rule, kind, cx));
                            })
                            .into_any_element(),
                    ]))
            }
            Some(CleanupDraft::Ready(proposal)) => {
                // A worktree plan with work needs the second confirmation.
                let needs_confirmation: bool = proposal
                    .worktree
                    .as_ref()
                    .is_some_and(|worktree| worktree.with_work);
                let confirmed: bool = model.read(cx).cleanup_book.work_confirmed;
                dialog
                    .child(plan_body(
                        &proposal,
                        (
                            now,
                            needs_confirmation
                                .then(|| work_confirmation(&model, confirmed, tokens)),
                        ),
                        (&scroll, &focus),
                        (&work_scroll, &work_focus),
                        &mono,
                        tokens,
                    ))
                    .footer(footer(vec![
                        cancel_button(model.clone()),
                        apply_button(&proposal, &model, needs_confirmation && !confirmed),
                    ]))
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::cleanup::{SizeKind, UnitFacts};

    #[test]
    fn growth_warns_if_a_second_scheduled_reading_may_fall_outside_the_period() {
        assert_eq!(interval_advice(7, None), None);
        assert_eq!(interval_advice(7, Some(86_400)), None);
        assert!(
            interval_advice(1, Some(86_400))
                .unwrap()
                .contains("longer period")
        );
        assert!(
            interval_advice(30, Some(30 * 86_400))
                .unwrap()
                .contains("30 days")
        );
    }

    #[test]
    fn an_unavailable_or_stale_forecast_gives_no_deadline() {
        use svalnir_agent::capacity::{EstimateLimits, forecast};
        use svalnir_core::quantity::{Bytes, Nanoseconds};
        let value = forecast(
            &[],
            Bytes::new(100),
            EstimateLimits::for_sample_interval(Nanoseconds::new(1_000_000_000)),
        );
        assert!(
            warning_text(&Loadable::Ready(Arc::new(value.clone())))
                .contains("No reliable forecast")
        );
        assert!(warning_text(&Loadable::Stale(Arc::new(value))).contains("unavailable"));
    }

    #[test]
    fn a_size_says_what_it_is_and_an_unmeasured_unit_has_no_zero() {
        let mut unit = UnitRow {
            path: "/p".to_owned(),
            size: Some(1536),
            size_kind: SizeKind::WholeCache,
            partial: true,
            reason: None,
            exclude_path: None,
            worktree: None,
            facts: UnitFacts::default(),
        };
        assert_eq!(
            unit_size(&unit),
            "1.5 KiB whole cache, not a reclaim figure, partial"
        );
        unit.size = None;
        assert_eq!(unit_size(&unit), "— not measured");
    }

    #[test]
    fn a_lifecycle_state_is_not_an_alarm() {
        assert_eq!(lifecycle_tone("proposed"), Tone::Neutral);
        assert_eq!(lifecycle_tone("manual_action_validated"), Tone::Brand);
    }

    #[test]
    fn a_removal_empties_the_end_of_its_tile_and_keeps_each_tile_in_place() {
        use crate::actions::cleanup::Removal;

        let snapshot: CleanupSnapshot = crate::actions::fixture_cleanup::snapshot();
        let tiles: Vec<(&RuleInspection, u64)> = chart_rules(&snapshot);
        assert!(tiles.len() >= 2, "the fixture has two tiles or more");
        let items: Vec<ChartItem> = tiles
            .iter()
            .map(|(rule, figure)| ChartItem {
                label: rule.rule.clone(),
                bytes: *figure,
                color: gpui_kit::hsla(0.5, 0.5, 0.5, 1.0),
                activatable: true,
                inert: false,
                density: None,
                change: None,
                area: None,
            })
            .collect();
        let total: u64 = tiles.iter().map(|(_, figure)| figure).sum();
        let (before, _) = layout_field(
            &items,
            total,
            None,
            StorageLayout::Tiles,
            CHART_COLUMNS,
            CHART_ROWS,
        );
        let mut book = CleanupBook::default();
        let removed: String = tiles[0].0.rule.clone();
        // Three points of one operation: none, one of three, and each target.
        for (verified, fill) in [(0_usize, 1.0_f32), (1, 2.0 / 3.0), (3, 0.0)] {
            book.set_removal(
                &removed,
                Removal {
                    verified,
                    targets: 3,
                },
            );
            let mut field = before.clone();
            apply_removals(&mut field, &tiles, &book);
            assert!((field.segments[0].fill - fill).abs() < 1e-6, "{verified}");
            for (index, (after, earlier)) in field.segments.iter().zip(&before.segments).enumerate()
            {
                // Each tile keeps its cells; only the removed tile changes
                // its fill.
                assert_eq!(after.rect, earlier.rect, "{index}");
                if index > 0 {
                    assert!((after.fill - earlier.fill).abs() < f32::EPSILON);
                }
            }
        }
    }
}
