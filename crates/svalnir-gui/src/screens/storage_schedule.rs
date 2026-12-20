use crate::{
    theme::tokens::{self, Tokens, to_hsla},
    ui::pill::{StatusPill, Tone},
};
use gpui_kit::{
    AnyElement, FontWeight, IntoElement, ParentElement, Styled, TestSupportExt as _,
    component::{h_flex, v_flex},
    div,
    prelude::*,
};
use svalnir_agent::runtime::storage_schedule::{ScheduleStatus, TaskStatus};
use svalnir_core::time::WallTime;

fn utc(seconds: i64) -> String {
    WallTime::from_unix(seconds, 0).map_or_else(
        |_| "Unknown".to_owned(),
        |time| {
            format!(
                "{} UTC",
                time.to_string().trim_end_matches('Z').replace('T', " ")
            )
        },
    )
}

fn timing(task: &TaskStatus) -> String {
    let success = task.last_success.map_or_else(|| "None yet".to_owned(), utc);
    let due = utc(task.next_due);
    let mut line = format!("Last success  {success}   ·   Next due  {due}");
    if let Some(attempt) = task.last_attempt
        && task.last_success.is_none_or(|saved| attempt > saved)
    {
        line.push_str("   ·   Last attempt  ");
        line.push_str(&utc(attempt));
    }
    line
}

fn label(task: &TaskStatus) -> (&'static str, Tone) {
    if task.running {
        ("Running at last update", Tone::Brand)
    } else if task.failed {
        ("Failed", Tone::Negative)
    } else if task.reason.is_some() {
        ("Needs review", Tone::Warning)
    } else {
        ("Scheduled", Tone::Neutral)
    }
}

fn task_row(
    id: &'static str,
    title: &'static str,
    task: &TaskStatus,
    tokens: &Tokens,
) -> AnyElement {
    let (state, tone) = label(task);
    let time = timing(task);
    let heading = task
        .root
        .as_ref()
        .map_or_else(|| title.to_owned(), |root| format!("{title} · {root}"));
    let mut row = v_flex()
        .id(id)
        .test_support()
        .aria_label(format!(
            "{heading}. {state}. {time}. {}",
            task.reason.as_deref().unwrap_or_default()
        ))
        .gap(tokens::SPACE_1)
        .child(
            h_flex()
                .items_center()
                .flex_wrap()
                .gap(tokens::SPACE_2)
                .child(
                    div()
                        .text_size(tokens::TEXT_DATA)
                        .font_weight(FontWeight::MEDIUM)
                        .child(super::middle_ellipsis(&heading, super::MAX_PATH_CHARS)),
                )
                .child(StatusPill::new(state, tone).id(format!("{id}-state"))),
        )
        .child(
            div()
                .text_size(tokens::TEXT_CAPTION)
                .text_color(to_hsla(tokens.muted_foreground))
                .child(time),
        );
    if let Some(reason) = &task.reason {
        row = row.child(div().text_size(tokens::TEXT_CAPTION).child(reason.clone()));
    }
    row.into_any_element()
}

pub(super) fn schedule(
    status: &Result<Option<ScheduleStatus>, String>,
    tokens: &Tokens,
) -> AnyElement {
    let snapshot = match status {
        Ok(Some(snapshot)) => snapshot,
        Ok(None) => return div().into_any_element(),
        Err(error) => {
            return super::caption(
                "storage-schedule-error",
                format!("Background schedule unavailable. {error}"),
                tokens,
            );
        }
    };
    let mut rows = v_flex().gap(tokens::SPACE_3);
    if let Some(task) = &snapshot.scan {
        rows = rows.child(task_row(
            "storage-schedule-scan",
            "Background scan",
            task,
            tokens,
        ));
    }
    if let Some(task) = &snapshot.inspection {
        rows = rows.child(task_row(
            "storage-schedule-inspection",
            "Rule inspection",
            task,
            tokens,
        ));
    }
    rows.into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedule_dates_are_utc_and_an_unsuccessful_attempt_keeps_the_previous_success() {
        let mut task = TaskStatus {
            root: Some("~/builds".into()),
            interval_seconds: 86_400,
            last_success: Some(0),
            last_attempt: Some(86_400),
            next_due: 172_800,
            running: false,
            failed: true,
            reason: Some("The folder is missing.".into()),
        };
        let line = timing(&task);
        assert!(line.contains("Last success  1970-01-01 00:00:00 UTC"));
        assert!(line.contains("Next due  1970-01-03 00:00:00 UTC"));
        assert!(line.contains("Last attempt  1970-01-02 00:00:00 UTC"));
        assert_eq!(label(&task), ("Failed", Tone::Negative));
        task.failed = false;
        task.last_success = None;
        task.last_attempt = None;
        assert!(timing(&task).contains("None yet"));
        assert!(!timing(&task).contains("Last attempt"));
        assert_eq!(label(&task), ("Needs review", Tone::Warning));
        task.running = true;
        assert_eq!(label(&task).1, Tone::Brand);
        assert_eq!(utc(i64::MAX), "Unknown");
    }
}
