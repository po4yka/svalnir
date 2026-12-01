//! The Trash part of `disk` and `report`: the bounded reading of the Trash
//! of the user (`docs/RESOURCE_MODEL.md` section 7, "Trash reading").
//!
//! The figures are labeled "in Trash". They are allocated storage, not
//! reclaimed capacity and not a reclaim estimate. A location that the
//! reading could not measure is unavailable with its cause, and a reading
//! that a bound stopped is a lower bound; neither is zero.

use serde::Serialize;
use svalnir_agent::capacity::{
    TrashFigures, TrashLimits, TrashReport, TrashUnavailable, read_trash,
};
use svalnir_agent::scan::{CancellationToken, PrivateBytes, ScanCompletion, WallScanClock};

use super::scan::consent_gate;
use crate::environment::Environment;
use crate::text::{escape, field, human_bytes, put_line};

/// The width of the labels of the text form.
const LABEL_WIDTH: usize = 20;

/// The Trash part, or why the reading did not run.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct TrashView {
    /// The reading. `null` when no home directory is known.
    reading: Option<TrashReport>,
    /// Why there is no reading.
    unavailable: Option<&'static str>,
}

impl TrashView {
    /// Reads the Trash below the home directory of the account record,
    /// with the Full Disk Access state of this process.
    pub(crate) fn collect(environment: &Environment) -> Self {
        match consent_gate(environment) {
            None => Self::of(None),
            Some(gate) => Self::of(Some(read_trash(
                &gate,
                &TrashLimits::default(),
                &CancellationToken::new(),
                &WallScanClock,
            ))),
        }
    }

    /// The view of a reading.
    pub(crate) fn of(reading: Option<TrashReport>) -> Self {
        let unavailable: Option<&'static str> = reading.is_none().then_some("home_not_known");
        Self {
            reading,
            unavailable,
        }
    }

    /// The text form.
    pub(crate) fn render(&self, out: &mut String) {
        let Some(report) = &self.reading else {
            put_line!(out, "Trash");
            field(
                out,
                "Trash",
                LABEL_WIDTH,
                "unavailable (the home directory is not known)",
            );
            return;
        };
        put_line!(out, "Trash ({})", report.label);
        for reading in &report.readings {
            field(
                out,
                reading.location.display_name(),
                LABEL_WIDTH,
                &figures_text(&reading.figures),
            );
        }
        put_line!(out, "  {}", report.note);
    }
}

fn cause_text(cause: TrashUnavailable) -> &'static str {
    match cause {
        TrashUnavailable::ConsentRequired => "consent_required: Full Disk Access is not granted",
        TrashUnavailable::Absent => "the folder does not exist",
        TrashUnavailable::NotDirectory => "the location is not a folder",
        TrashUnavailable::RootUnavailable => "the folder cannot be read",
        TrashUnavailable::Unsupported => "not supported on this system",
    }
}

/// The text of the figures of one location.
pub(crate) fn figures_text(figures: &TrashFigures) -> String {
    match figures {
        TrashFigures::Unavailable { cause, .. } => format!("unavailable ({})", cause_text(*cause)),
        TrashFigures::Measured {
            completion,
            time_limit_reached,
            top_level_entries,
            allocated_bytes,
            private_allocated_bytes,
            ..
        } => {
            let bound: &str = if figures.is_partial() {
                "at least "
            } else {
                ""
            };
            let mut text: String = format!(
                "{bound}{} in Trash, {bound}{} {}",
                human_bytes(allocated_bytes.get()),
                top_level_entries.get(),
                if top_level_entries.get() == 1 {
                    "entry"
                } else {
                    "entries"
                },
            );
            if let PrivateBytes::Available { bytes } = private_allocated_bytes {
                let private: String = human_bytes(bytes.get());
                text.push_str(" (");
                text.push_str(bound);
                text.push_str(&private);
                text.push_str(" private)");
            }
            if figures.is_partial() {
                let why: &str = match (completion, time_limit_reached) {
                    (_, true) => "the time limit stopped the reading",
                    (ScanCompletion::EntryLimitReached, false) => {
                        "the entry limit stopped the reading"
                    }
                    _ => "a part could not be read",
                };
                text.push_str(" [partial: ");
                text.push_str(&escape(why));
                text.push(']');
            }
            text
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use svalnir_agent::capacity::{TrashLimits, read_trash};
    use svalnir_agent::scan::{CancellationToken, ConsentGate, FullDiskAccess, WallScanClock};
    use svalnir_core::file::LosslessPath;
    use svalnir_core::quantity::EntryCount;

    use super::TrashView;

    fn view(access: FullDiskAccess, limits: &TrashLimits) -> (TrashView, tempfile::TempDir) {
        let home = tempfile::tempdir().unwrap();
        fs::write(home.path().join("outside.bin"), vec![1_u8; 50_000]).unwrap();
        fs::create_dir(home.path().join(".Trash")).unwrap();
        for index in 0..3 {
            fs::write(
                home.path().join(format!(".Trash/item-{index}.bin")),
                vec![1_u8; 20_000],
            )
            .unwrap();
        }
        let gate = ConsentGate {
            home: LosslessPath::from_path(home.path()).unwrap(),
            full_disk_access: access,
            left_out: Vec::new(),
        };
        let report = read_trash(&gate, limits, &CancellationToken::new(), &WallScanClock);
        (TrashView::of(Some(report)), home)
    }

    #[test]
    fn the_text_labels_the_figures_in_trash() {
        let (view, _home) = view(FullDiskAccess::Granted, &TrashLimits::default());
        let mut text = String::new();
        view.render(&mut text);
        assert!(text.starts_with("Trash (in Trash)\n"), "{text}");
        assert!(text.contains("in Trash, 3 entries"), "{text}");
        assert!(text.contains("not reclaimed capacity"), "{text}");
        assert!(!text.contains("at least"), "{text}");
        let json = serde_json::to_value(&view).unwrap();
        assert_eq!(json["reading"]["label"], "in Trash");
        assert_eq!(json["reading"]["readings"][0]["location"], "home");
        assert_eq!(
            json["reading"]["readings"][0]["figures"]["state"],
            "measured"
        );
        assert_eq!(
            json["reading"]["readings"][0]["figures"]["top_level_entries"],
            "3"
        );
    }

    #[test]
    fn without_full_disk_access_the_text_says_unavailable_and_no_zero() {
        let (view, _home) = view(FullDiskAccess::NotGranted, &TrashLimits::default());
        let mut text = String::new();
        view.render(&mut text);
        assert!(
            text.contains("unavailable (consent_required: Full Disk Access is not granted)"),
            "{text}"
        );
        assert!(!text.contains("0 B"), "{text}");
        let json = serde_json::to_value(&view).unwrap();
        assert_eq!(
            json["reading"]["readings"][0]["figures"]["cause"],
            "consent_required"
        );
        assert!(json["reading"]["readings"][0]["figures"]["allocated_bytes"].is_null());
    }

    #[test]
    fn a_bounded_reading_is_a_lower_bound() {
        let limits = TrashLimits {
            max_entries: EntryCount::new(2),
            ..TrashLimits::default()
        };
        let (view, _home) = view(FullDiskAccess::Granted, &limits);
        let mut text = String::new();
        view.render(&mut text);
        assert!(text.contains("at least"), "{text}");
        assert!(
            text.contains("[partial: the entry limit stopped the reading]"),
            "{text}"
        );
    }
}
