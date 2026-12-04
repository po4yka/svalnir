//! The headroom dial: three rings of round dots for disk, swap, and memory
//! pressure (`DESIGN.md` section 5, "Dot rings and the session chart").
//!
//! `dial_model` is pure: it turns one host reading into the dots of the
//! rings and the texts. `HeadroomDial` paints the rings from one canvas.
//! `DialLegend` is the legend beside the dial.

use crate::{
    data::model::{HostSnapshot, Measured, PressureLevel},
    theme::{
        glow, motion,
        tokens::{self, Tokens, to_hsla},
    },
    ui::{
        chart_tip::{ChartTip, TipContent},
        data_state::{UNAVAILABLE_TEXT, format_bytes, used_capacity},
        pill::{StatusPill, Tone},
        ring_center::RingCenter,
        surface::Inset,
    },
    viz::{
        hover::{FocusTarget, Tween, take_launch_focus},
        led::{LedStyle, lit_color},
        runway::{Estimate, Runway},
    },
};
use gpui_kit::{
    App, Bounds, BoxShadow, Corners, Entity, FocusHandle, FontWeight, Hsla,
    InteractiveElement as _, IntoElement, ParentElement as _, Pixels, Point, RenderOnce, Role,
    SharedString, StatefulInteractiveElement as _, Styled as _, TestSupportExt as _, Window,
    canvas,
    component::{
        ActiveTheme as _,
        button::{Button, ButtonVariants as _},
        h_flex, v_flex,
    },
    div, fill, point, px, size,
};
use std::{
    cell::Cell,
    rc::Rc,
    time::{Duration, Instant},
};

/// The side of the square of the dial, in pixels.
pub const DIAL_SIZE: f32 = 240.0;
/// The number of tick dots on the dial face.
pub const TICK_DOTS: usize = 48;
/// The radius of the tick dots, in pixels.
pub const TICK_RADIUS: f32 = 102.0;
/// The diameter of a tick dot, in pixels.
const TICK_PX: f32 = 2.0;
/// The radius of the scale labels, in pixels.
pub const LABEL_RADIUS: f32 = 113.0;
/// The scale labels, at the top, right, bottom, and left.
pub const SCALE_LABELS: [&str; 4] = ["0", "25", "50", "75"];
/// The radius where the start line begins and ends, in pixels.
pub const START_INNER: f32 = 52.0;
/// The outer radius of the start line, in pixels.
pub const START_OUTER: f32 = 98.0;
/// The gap between a ring name and the start line, in pixels.
const NAME_GAP: f32 = 6.0;
/// The width of one character of a mono text of 10 px, in pixels.
const MONO_10: f32 = 6.0;
/// The height of a line of a 10 px label, in pixels.
const LABEL_LINE: f32 = 12.0;
/// The radius of each ring, from the outside.
pub const RING_RADII: [f32; 3] = [90.0, 76.0, 62.0];
/// The number of dots of each ring.
pub const RING_DOTS: [usize; 3] = [96, 80, 64];
/// The diameter of one dot, in pixels.
pub const DOT_PX: f32 = 4.0;
/// The delay between the entry of two rings.
pub const RING_STAGGER: Duration = motion::RING_STAGGER;
/// The share of full strength that a ring without the pick shows.
const UNPICKED_ALPHA: f32 = 0.55;

/// The resource of a ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingKind {
    /// Used space of the startup volume.
    Disk,
    /// Used swap.
    Swap,
    /// The memory pressure state.
    Pressure,
}

impl RingKind {
    /// The name of the resource, as the legend shows it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Disk => "Disk",
            Self::Swap => "Swap",
            Self::Pressure => "Memory pressure",
        }
    }

    /// The name of the ring on the dial face, in lower case.
    #[must_use]
    pub const fn short_name(self) -> &'static str {
        match self {
            Self::Disk => "disk",
            Self::Swap => "swap",
            Self::Pressure => "pressure",
        }
    }

    /// The sentence of the detail panel that says what the ring shows.
    #[must_use]
    pub const fn sentence(self) -> &'static str {
        match self {
            Self::Disk => "The share of the startup volume that is in use.",
            Self::Swap => "The swap space that the system uses.",
            Self::Pressure => "The memory pressure state that the system reports.",
        }
    }

    /// The index of the ring, from the outside.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Disk => 0,
            Self::Swap => 1,
            Self::Pressure => 2,
        }
    }
}

/// What one ring shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingState {
    /// No reading: each second dot is empty and the others are not drawn.
    Unavailable,
    /// A used share: `lit` dots of the used part, then `soft` dots of the
    /// part that the system can reclaim.
    Used {
        /// The dots of the used part.
        lit: usize,
        /// The dots of the soft part, after the used part.
        soft: usize,
    },
    /// The pressure state.
    Pressure(PressureLevel),
}

/// One ring of the dial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ring {
    /// The resource.
    pub kind: RingKind,
    /// The number of dots.
    pub dots: usize,
    /// What the ring shows.
    pub state: RingState,
    /// The value for the legend: a text, or an em dash.
    pub value: String,
    /// A second legend line: the soft part, or the reason.
    pub detail: Option<String>,
    /// The used share in parts per million, for the pick.
    pub share_ppm: Option<u64>,
    /// The center value when this ring is picked.
    pub center_value: String,
    /// The one-line center caption when this ring is picked.
    pub center_caption: String,
    /// The rows of the detail panel: a label and a value. A value that is
    /// not measured is an em dash.
    pub rows: Vec<(&'static str, String)>,
    /// The sentence below the rows of the detail panel.
    pub note: String,
    /// The runway of the ring; only the disk ring has one.
    pub runway: Option<RunwayView>,
}

/// What a ring shows of the runway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunwayView {
    /// The text: "≈ 3 h", "steady".
    pub text: String,
    /// The measured readings behind the estimate.
    pub readings: usize,
    /// The dots that the trend takes in the next hour, from the head on. The
    /// paint caps it at the end of the ring.
    pub next_hour_dots: usize,
}

impl Ring {
    /// The headline of the detail panel: the used share of a ring that has
    /// one ("49% used"), and the center value otherwise. The rows have the
    /// used value, so the headline does not repeat it.
    #[must_use]
    pub fn detail_headline(&self) -> String {
        match (self.kind, self.share_ppm) {
            (RingKind::Disk | RingKind::Swap, Some(ppm)) => {
                format!("{} used", share_percent_text(ppm))
            }
            _ => self.center_value.clone(),
        }
    }

    /// The accessible label of the detail panel: the title, the headline,
    /// each row, and the sentence.
    #[must_use]
    pub fn detail_label(&self) -> String {
        let mut parts: Vec<String> = vec![self.kind.name().to_owned(), self.detail_headline()];
        parts.extend(
            self.rows
                .iter()
                .map(|(label, value)| format!("{label} {value}")),
        );
        parts.push(self.note.clone());
        parts.join(". ")
    }
}

/// A byte count as a float; an estimate needs no exact value.
#[expect(
    clippy::cast_precision_loss,
    reason = "an estimate needs no exact bytes"
)]
const fn value_as_f64(value: u64) -> f64 {
    value as f64
}

/// A rounded, non-negative float as a count of dots, saturating.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the value is clamped to 0 and 1000 first"
)]
fn dots_of(value: f64) -> usize {
    value.clamp(0.0, 1000.0) as usize
}

fn text_or_dash(value: &Measured<u64>) -> String {
    match value {
        Measured::Value(bytes) => bytes_text(*bytes),
        Measured::Unavailable(_) => UNAVAILABLE_TEXT.to_owned(),
    }
}

/// The rows of the detail panel of ring `kind` for `host`. A value that is
/// not measured is an em dash. A swap with no swap space has no row.
fn detail_rows(kind: RingKind, host: &HostSnapshot) -> Vec<(&'static str, String)> {
    match kind {
        RingKind::Disk => {
            // The ring has no reading for a volume of no capacity: no row
            // shows a number then.
            if host.disk_total.value() == Some(&0) {
                return ["Used", "Available", "Free", "Reclaimable", "Total"]
                    .map(|label| (label, UNAVAILABLE_TEXT.to_owned()))
                    .to_vec();
            }
            let used: Measured<u64> = used_capacity(&host.disk_total, &host.disk_available);
            let reclaimable: String = match (&host.disk_available, &host.disk_free) {
                (Measured::Value(available), Measured::Value(free)) if available >= free => {
                    bytes_text(available - free)
                }
                _ => UNAVAILABLE_TEXT.to_owned(),
            };
            vec![
                ("Used", text_or_dash(&used)),
                ("Available", text_or_dash(&host.disk_available)),
                ("Free", text_or_dash(&host.disk_free)),
                ("Reclaimable", reclaimable),
                ("Total", text_or_dash(&host.disk_total)),
            ]
        }
        RingKind::Swap => match (&host.swap_used, &host.swap_total) {
            (Measured::Value(_), Measured::Value(0)) if host.swap_used.value() == Some(&0) => {
                Vec::new()
            }
            (Measured::Value(used), Measured::Value(total)) if used <= total && *total > 0 => {
                vec![("Used", bytes_text(*used)), ("Total", bytes_text(*total))]
            }
            (Measured::Value(_), Measured::Value(_)) => vec![
                ("Used", UNAVAILABLE_TEXT.to_owned()),
                ("Total", UNAVAILABLE_TEXT.to_owned()),
            ],
            (used, total) => vec![("Used", text_or_dash(used)), ("Total", text_or_dash(total))],
        },
        RingKind::Pressure => {
            let (state, source): (String, String) = match &host.pressure {
                Measured::Value(level) => (level.label().to_owned(), host.source.to_owned()),
                Measured::Unavailable(_) => {
                    (UNAVAILABLE_TEXT.to_owned(), UNAVAILABLE_TEXT.to_owned())
                }
            };
            vec![("State", state), ("Source", source)]
        }
    }
}

/// The sentence below the rows of the detail panel.
fn detail_note(kind: RingKind, rows: &[(&'static str, String)]) -> String {
    if kind == RingKind::Swap && rows.is_empty() {
        "The system has no swap space, so the panel has no row.".to_owned()
    } else {
        kind.sentence().to_owned()
    }
}

/// The three rings and the picked ring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialModel {
    /// The rings, from the outside: disk, swap, pressure.
    pub rings: [Ring; 3],
    /// The index of the picked ring.
    pub picked: usize,
}

impl DialModel {
    /// The accessible label: the three values in words.
    #[must_use]
    pub fn label(&self) -> String {
        let parts: Vec<String> = self
            .rings
            .iter()
            .map(|ring| match &ring.detail {
                Some(detail) => format!("{}: {}, {detail}", ring.kind.name(), ring.value),
                None => format!("{}: {}", ring.kind.name(), ring.value),
            })
            .collect();
        format!("Headroom. {}.", parts.join(". "))
    }
}

/// The lit dots of `value` in `capacity`, of `dots` dots: the rounded share,
/// at least 1 for a nonzero value, and all dots only when the value reaches
/// the capacity. A capacity of 0 has no lit dot.
#[must_use]
pub fn lit_dots(value: u64, capacity: u64, dots: usize) -> usize {
    if capacity == 0 || value == 0 || dots == 0 {
        return 0;
    }
    if value >= capacity {
        return dots;
    }
    let wide_dots: u128 = u128::try_from(dots).unwrap_or(0);
    let wide_capacity: u128 = u128::from(capacity);
    let rounded: u128 = (u128::from(value) * wide_dots * 2 + wide_capacity) / (wide_capacity * 2);
    let rounded: usize = usize::try_from(rounded).unwrap_or(dots);
    rounded.clamp(1, dots.saturating_sub(1).max(1))
}

/// The share of `value` in `capacity` in parts per million. A nonzero value
/// below capacity is at least 1 and at most 999 999, so a text of the share
/// can tell it from 0 and from the full capacity.
#[must_use]
pub fn share_ppm(value: u64, capacity: u64) -> u64 {
    if capacity == 0 || value == 0 {
        return 0;
    }
    if value >= capacity {
        return 1_000_000;
    }
    let ppm: u128 = u128::from(value) * 1_000_000 / u128::from(capacity);
    u64::try_from(ppm).unwrap_or(999_999).clamp(1, 999_999)
}

/// The text of a share in parts per million: "0%" only for 0, "<1%" below
/// 1%, "100%" only for the full capacity, and 99% at most otherwise.
#[must_use]
pub fn share_percent_text(ppm: u64) -> String {
    if ppm == 0 {
        "0%".to_owned()
    } else if ppm >= 1_000_000 {
        "100%".to_owned()
    } else if ppm < 10_000 {
        "<1%".to_owned()
    } else {
        format!("{}%", (ppm / 10_000).min(99))
    }
}

fn bytes_text(bytes: u64) -> String {
    let (value, unit) = format_bytes(bytes);
    format!("{value} {unit}")
}

fn unavailable_ring(kind: RingKind, reason: &str) -> Ring {
    Ring {
        kind,
        dots: RING_DOTS[kind.index()],
        state: RingState::Unavailable,
        value: UNAVAILABLE_TEXT.to_owned(),
        detail: Some(reason.to_owned()),
        share_ppm: None,
        center_value: UNAVAILABLE_TEXT.to_owned(),
        center_caption: format!("{} unavailable", kind.name()),
        rows: Vec::new(),
        note: String::new(),
        runway: None,
    }
}

fn disk_ring(host: &HostSnapshot) -> Ring {
    let kind: RingKind = RingKind::Disk;
    let dots: usize = RING_DOTS[kind.index()];
    let used: Measured<u64> = used_capacity(&host.disk_total, &host.disk_available);
    let (Measured::Value(used), Measured::Value(total)) = (&used, &host.disk_total) else {
        let reason: &str = match (&used, &host.disk_total) {
            (Measured::Unavailable(reason), _) | (_, Measured::Unavailable(reason)) => reason,
            _ => "no reading",
        };
        return unavailable_ring(kind, reason);
    };
    if *total == 0 {
        return unavailable_ring(kind, "the volume reports no capacity");
    }
    let lit: usize = lit_dots(*used, *total, dots);
    let soft_bytes: Option<u64> = match (&host.disk_available, &host.disk_free) {
        (Measured::Value(available), Measured::Value(free)) if available > free => {
            Some(available - free)
        }
        _ => None,
    };
    let soft: usize = soft_bytes
        .map_or(0, |bytes| lit_dots(bytes, *total, dots))
        .min(dots - lit);
    Ring {
        kind,
        dots,
        state: RingState::Used { lit, soft },
        value: format!("{} used of {}", bytes_text(*used), bytes_text(*total)),
        detail: None,
        share_ppm: Some(share_ppm(*used, *total)),
        center_value: bytes_text(*used),
        center_caption: "Disk used".to_owned(),
        rows: Vec::new(),
        note: String::new(),
        runway: None,
    }
}

fn swap_ring(host: &HostSnapshot) -> Ring {
    let kind: RingKind = RingKind::Swap;
    let dots: usize = RING_DOTS[kind.index()];
    let (Measured::Value(used), Measured::Value(total)) = (&host.swap_used, &host.swap_total)
    else {
        let reason: &str = match (&host.swap_used, &host.swap_total) {
            (Measured::Unavailable(reason), _) | (_, Measured::Unavailable(reason)) => reason,
            _ => "no reading",
        };
        return unavailable_ring(kind, reason);
    };
    if *total == 0 {
        if *used > 0 {
            return unavailable_ring(kind, "swap use is reported without swap space");
        }
        return Ring {
            kind,
            dots,
            state: RingState::Used { lit: 0, soft: 0 },
            value: "No swap space".to_owned(),
            detail: None,
            share_ppm: None,
            center_value: "None".to_owned(),
            center_caption: "No swap space".to_owned(),
            rows: Vec::new(),
            note: String::new(),
            runway: None,
        };
    }
    if used > total {
        return unavailable_ring(kind, "swap use is larger than the swap space");
    }
    Ring {
        kind,
        dots,
        state: RingState::Used {
            lit: lit_dots(*used, *total, dots),
            soft: 0,
        },
        value: format!("{} used of {}", bytes_text(*used), bytes_text(*total)),
        detail: None,
        share_ppm: Some(share_ppm(*used, *total)),
        center_value: bytes_text(*used),
        center_caption: "Swap used".to_owned(),
        rows: Vec::new(),
        note: String::new(),
        runway: None,
    }
}

fn pressure_ring(host: &HostSnapshot) -> Ring {
    let kind: RingKind = RingKind::Pressure;
    match &host.pressure {
        Measured::Value(level) => Ring {
            kind,
            dots: RING_DOTS[kind.index()],
            state: RingState::Pressure(*level),
            value: level.label().to_owned(),
            detail: None,
            share_ppm: None,
            center_value: level.label().to_owned(),
            center_caption: "Memory pressure".to_owned(),
            rows: Vec::new(),
            note: String::new(),
            runway: None,
        },
        Measured::Unavailable(reason) => unavailable_ring(kind, reason),
    }
}

/// The index of the picked ring. In this order: the pressure ring while the
/// state is not normal; the ring with the largest used share above 0 (the
/// first of equal shares wins); the pressure ring when it is measured; the
/// first measured ring; ring 0. A ring with no capacity or a share of 0 does
/// not win over a measured ring.
fn pick(rings: &[Ring; 3]) -> usize {
    if matches!(
        rings[2].state,
        RingState::Pressure(PressureLevel::Warning | PressureLevel::Critical)
    ) {
        return 2;
    }
    let mut best: Option<(usize, u64)> = None;
    for (index, ring) in rings.iter().enumerate().take(2) {
        if let Some(share) = ring.share_ppm
            && share > 0
            && best.is_none_or(|(_, top)| share > top)
        {
            best = Some((index, share));
        }
    }
    if let Some((index, _)) = best {
        return index;
    }
    if matches!(rings[2].state, RingState::Pressure(_)) {
        return 2;
    }
    rings
        .iter()
        .position(|ring| ring.state != RingState::Unavailable)
        .unwrap_or(0)
}

/// The model of the dial for one host reading.
#[must_use]
pub fn dial_model(host: &HostSnapshot) -> DialModel {
    dial_model_with(host, None)
}

/// Like [`dial_model`], and the disk ring shows the runway of `estimate`: a
/// row, a note, and the dots of the next hour.
#[must_use]
pub fn dial_model_with(host: &HostSnapshot, estimate: Option<&Estimate>) -> DialModel {
    let mut rings: [Ring; 3] = [disk_ring(host), swap_ring(host), pressure_ring(host)];
    for ring in &mut rings {
        ring.rows = detail_rows(ring.kind, host);
        ring.note = detail_note(ring.kind, &ring.rows);
    }
    if let (Some(estimate), Some(Measured::Value(total))) = (estimate, Some(&host.disk_total))
        && let RingState::Used { lit, .. } = rings[0].state
    {
        let ring: &mut Ring = &mut rings[0];
        let text: String = estimate.text();
        let per_dot: f64 =
            value_as_f64(*total) / value_as_f64(u64::try_from(ring.dots).unwrap_or(1));
        let falling: bool = matches!(estimate.runway, Runway::Falling { .. });
        let wanted: usize = if per_dot > 0.0 && falling {
            // Below half a dot the ring shows no dot: one dot would state
            // more space than the trend takes.
            dots_of((estimate.trend.taken_in_hour() / per_dot).round())
        } else {
            0
        };
        ring.rows.push(("Runway", text.clone()));
        ring.note = format!(
            "{} Runway: estimate from {} readings.",
            ring.note,
            estimate.readings()
        );
        ring.runway = Some(RunwayView {
            text,
            readings: estimate.readings(),
            next_hour_dots: wanted.min(ring.dots - lit.min(ring.dots)),
        });
    }
    let picked: usize = pick(&rings);
    DialModel { rings, picked }
}

/// The lit count that eases from `from` to `to` at `progress`
/// (`0.0..=1.0`) with `ease-ui-out`. It starts at `from` and ends exactly at
/// `to`; a shrink eases down in the same way.
#[must_use]
pub fn eased_count(from: usize, to: usize, progress: f32) -> usize {
    if from == to || progress >= 1.0 {
        return to;
    }
    let eased: f32 = motion::ease_ui_out(progress);
    let span: usize = from.abs_diff(to);
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss,
        reason = "a dot count is far below 2^24; the product is rounded and clamped first"
    )]
    let moved: usize = (span as f32 * eased.clamp(0.0, 1.0)).round() as usize;
    let moved: usize = moved.min(span);
    if to > from {
        from + moved
    } else {
        from - moved
    }
}

/// The lit count of a ring that shows a used share, or `None`.
#[must_use]
pub const fn lit_of(ring: &Ring) -> Option<usize> {
    match ring.state {
        RingState::Used { lit, .. } => Some(lit),
        _ => None,
    }
}

/// The move of the heads of the rings to a new reading: a lit count eases
/// from the count on screen to the new count in `FRONT_EASE`.
#[derive(Debug, Clone, Copy, Default)]
pub struct HeadMove {
    from: [Option<usize>; 3],
    target: [Option<usize>; 3],
    start: Option<Instant>,
}

impl HeadMove {
    /// The lit counts on screen at `now`, and whether the move still runs.
    #[must_use]
    pub fn shown(&self, now: Instant) -> ([Option<usize>; 3], bool) {
        let Some(start) = self.start else {
            return (self.target, false);
        };
        let t: f32 = motion::progress(
            now.saturating_duration_since(start),
            Duration::ZERO,
            motion::FRONT_EASE,
        );
        if t >= 1.0 {
            return (self.target, false);
        }
        let mut out: [Option<usize>; 3] = self.target;
        for (slot, (from, to)) in out.iter_mut().zip(self.from.iter().zip(self.target)) {
            if let (Some(from), Some(to)) = (from, to) {
                *slot = Some(eased_count(*from, to, t));
            }
        }
        (out, true)
    }

    /// Takes the measured lit counts of a new reading. When a count changes
    /// and `animate` is true, the move starts from the counts on screen. The
    /// first reading, and any reading with `animate` false, applies at once.
    pub fn observe(&mut self, targets: [Option<usize>; 3], now: Instant, animate: bool) {
        if !animate {
            // Reduce Motion that comes on during a move ends the move.
            self.start = None;
        }
        if targets == self.target {
            return;
        }
        let first: bool = self.target.iter().all(Option::is_none);
        if animate && !first {
            self.from = self.shown(now).0;
            self.start = Some(now);
        } else {
            self.start = None;
        }
        self.target = targets;
    }
}

/// `model` with the lit counts of its used rings replaced by `lit_counts`, where a
/// ring has one. The soft part stays after the lit part, within the ring.
#[must_use]
pub fn with_lit_counts(model: &DialModel, lit_counts: [Option<usize>; 3]) -> DialModel {
    let mut out: DialModel = model.clone();
    for (ring, lit) in out.rings.iter_mut().zip(lit_counts) {
        if let (RingState::Used { lit: old, soft }, Some(lit)) = (&mut ring.state, lit) {
            *old = lit.min(ring.dots);
            *soft = (*soft).min(ring.dots - *old);
        }
    }
    out
}

/// How one dot of a ring is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dot {
    /// No dot: a gap between sectors, or a dot of an unavailable ring.
    Skip,
    /// An empty dot of the remaining part.
    Empty,
    /// A dot of the used part.
    Lit,
    /// The last lit dot.
    Head,
    /// A dot of the soft part.
    Soft,
    /// A dot of a pressure sector below the current state.
    Dim,
}

/// The first dot and the end (exclusive) of each pressure sector, with a gap
/// of one dot after each sector.
#[must_use]
pub fn sector_bounds(dots: usize) -> [(usize, usize); 3] {
    let free: usize = dots.saturating_sub(3);
    let base: usize = free / 3;
    let extra: usize = free % 3;
    let mut out: [(usize, usize); 3] = [(0, 0); 3];
    let mut start: usize = 0;
    for (index, slot) in out.iter_mut().enumerate() {
        let len: usize = base + usize::from(index < extra);
        *slot = (start, start + len);
        start += len + 1;
    }
    out
}

/// The sector of dot `index` of a pressure ring, or `None` for a gap.
#[must_use]
pub fn pressure_sector(index: usize, dots: usize) -> Option<usize> {
    sector_bounds(dots)
        .iter()
        .position(|(start, end)| index >= *start && index < *end)
}

/// The sector of a pressure level.
#[must_use]
pub const fn level_sector(level: PressureLevel) -> usize {
    match level {
        PressureLevel::Normal => 0,
        PressureLevel::Warning => 1,
        PressureLevel::Critical => 2,
    }
}

/// `count` scaled by `progress`, rounded; the full count at 1.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    reason = "a dot count is far below 2^24; the product is rounded and clamped first"
)]
fn scaled(count: usize, progress: f32) -> usize {
    if progress >= 1.0 {
        return count;
    }
    (count as f32 * progress.clamp(0.0, 1.0)).round() as usize
}

/// The dots of a ring. `sweep` is the progress `0.0..=1.0` of the entry of
/// this ring; it scales the lit count. `None` is the final state.
#[must_use]
pub fn dot_kinds(ring: &Ring, sweep: Option<f32>) -> Vec<Dot> {
    let p: f32 = sweep.unwrap_or(1.0);
    let mut dots: Vec<Dot> = vec![Dot::Empty; ring.dots];
    match ring.state {
        RingState::Unavailable => {
            for (index, dot) in dots.iter_mut().enumerate() {
                *dot = if index % 2 == 0 {
                    Dot::Empty
                } else {
                    Dot::Skip
                };
            }
        }
        RingState::Used { lit, soft } => {
            let reach: usize = scaled(lit + soft, p);
            let shown: usize = reach.min(lit);
            for (index, dot) in dots.iter_mut().enumerate() {
                if index < shown {
                    *dot = Dot::Lit;
                } else if index < reach && (index - lit) % 2 == 0 {
                    *dot = Dot::Soft;
                }
            }
            if shown > 0 {
                dots[shown - 1] = Dot::Head;
            }
        }
        RingState::Pressure(level) => {
            let current: usize = level_sector(level);
            let bounds: [(usize, usize); 3] = sector_bounds(ring.dots);
            let reach: usize = scaled(bounds[current].1, p);
            for (index, dot) in dots.iter_mut().enumerate() {
                *dot = match pressure_sector(index, ring.dots) {
                    None => Dot::Skip,
                    Some(sector) if index < reach && sector == current => Dot::Lit,
                    Some(sector) if index < reach && sector < current => Dot::Dim,
                    Some(_) => Dot::Empty,
                };
            }
            if let Some(last) = (0..reach.min(ring.dots))
                .rev()
                .find(|index| dots[*index] == Dot::Lit)
            {
                dots[last] = Dot::Head;
            }
        }
    }
    dots
}

/// The time that the whole entry of `rings` rings takes.
#[must_use]
pub fn sweep_total(rings: usize) -> Duration {
    motion::SLOW + RING_STAGGER.saturating_mul(u32::try_from(rings.saturating_sub(1)).unwrap_or(0))
}

/// The eased progress of ring `ring` at the overall progress `overall`
/// (`0.0..=1.0` of `sweep_total(rings)`): each ring starts 80 ms after the
/// ring outside it and takes `SLOW`.
#[must_use]
pub fn ring_progress(overall: f32, ring: usize, rings: usize) -> f32 {
    let elapsed: Duration = sweep_total(rings).mul_f32(overall.clamp(0.0, 1.0));
    let delay: Duration = RING_STAGGER.saturating_mul(u32::try_from(ring).unwrap_or(0));
    motion::ease_ui_out(motion::progress(elapsed, delay, motion::SLOW))
}

/// The center of dot `index` of `dots` on a ring of `radius`, from the center
/// of the dial. The first dot is at the top and the ring runs clockwise.
#[must_use]
pub fn dot_center(index: usize, dots: usize, radius: f32) -> (f32, f32) {
    #[expect(clippy::cast_precision_loss, reason = "a dot count is far below 2^24")]
    let turn: f32 = index as f32 / dots.max(1) as f32;
    let angle: f32 = turn * std::f32::consts::TAU - std::f32::consts::FRAC_PI_2;
    (radius * angle.cos(), radius * angle.sin())
}

/// The colors of the dial, from the tokens of one theme.
#[derive(Debug, Clone, Copy)]
pub struct DialColors {
    /// The disk ring.
    pub disk: Hsla,
    /// The swap ring.
    pub swap: Hsla,
    /// The Normal sector.
    pub positive: Hsla,
    /// The Warning sector.
    pub warning: Hsla,
    /// The Critical sector.
    pub negative: Hsla,
    /// An empty dot.
    pub empty: Hsla,
    /// The radial marker.
    pub marker: Hsla,
    /// The tick dots, the rails, and the empty marks of a key.
    pub border: Hsla,
    /// The labels, the major ticks, and the start line.
    pub muted: Hsla,
}

impl DialColors {
    /// The colors of the dark or the light theme.
    #[must_use]
    pub fn for_dark(dark: bool) -> Self {
        let tokens: &Tokens = Tokens::for_dark(dark);
        Self {
            disk: to_hsla(tokens.brand),
            swap: Hsla::from(crate::theme::palette::category_color(1, dark)),
            positive: to_hsla(tokens.positive),
            warning: to_hsla(tokens.warning),
            negative: to_hsla(tokens.negative),
            empty: LedStyle::for_dark(dark).lattice,
            marker: to_hsla(tokens.foreground),
            border: to_hsla(tokens.border),
            muted: to_hsla(tokens.muted_foreground),
        }
    }

    /// The color of a sector of the pressure ring.
    #[must_use]
    pub const fn sector(&self, sector: usize) -> Hsla {
        match sector {
            0 => self.positive,
            1 => self.warning,
            _ => self.negative,
        }
    }
}

fn dot_bounds(origin: Point<Pixels>, center: (f32, f32), side: f32) -> Bounds<Pixels> {
    Bounds::new(
        point(
            origin.x + px(DIAL_SIZE / 2.0 + center.0 - side / 2.0),
            origin.y + px(DIAL_SIZE / 2.0 + center.1 - side / 2.0),
        ),
        size(px(side), px(side)),
    )
}

/// The box of the name of ring `index` from the center of the dial: left,
/// top, right, and bottom, in pixels. The name ends `NAME_GAP` left of the
/// start line, at the height of the ring.
#[must_use]
pub fn name_box(index: usize) -> (f32, f32, f32, f32) {
    let kind: RingKind = [RingKind::Disk, RingKind::Swap, RingKind::Pressure][index.min(2)];
    #[expect(
        clippy::cast_precision_loss,
        reason = "a name has fewer than 16 characters"
    )]
    let width: f32 = kind.short_name().chars().count() as f32 * MONO_10;
    let right: f32 = -(0.5 + NAME_GAP);
    let y: f32 = -RING_RADII[index.min(2)];
    (
        right - width,
        y - LABEL_LINE / 2.0,
        right,
        y + LABEL_LINE / 2.0,
    )
}

/// Whether the name of ring `index` would cover a lit, soft, or dim dot of
/// any ring in the final state. The name is then hidden.
#[must_use]
pub fn name_hidden(model: &DialModel, index: usize) -> bool {
    let (left, top, right, bottom) = name_box(index);
    let reach: f32 = DOT_PX / 2.0;
    model.rings.iter().enumerate().any(|(ring_index, ring)| {
        dot_kinds(ring, None).iter().enumerate().any(|(dot, kind)| {
            let drawn: bool = matches!(kind, Dot::Lit | Dot::Head | Dot::Soft | Dot::Dim);
            let (x, y) = dot_center(dot, ring.dots, RING_RADII[ring_index]);
            drawn && x + reach > left && x - reach < right && y + reach > top && y - reach < bottom
        })
    })
}

/// Which ring names are hidden in the final state of `model`.
#[must_use]
pub fn names_hidden(model: &DialModel) -> [bool; 3] {
    std::array::from_fn(|index| name_hidden(model, index))
}

/// How far from the radius of a ring the pointer still picks it, in pixels.
pub const RING_REACH: f32 = 6.0;

/// The ring under the point `(x, y)`, in pixels from the top-left corner of the
/// dial. The pointer picks a ring when its distance from the center is within
/// `RING_REACH` of the ring radius, the nearest ring when more than one is
/// within reach. The center, the space between the rings, and the outside give
/// `None`.
#[must_use]
pub fn ring_at(x: f32, y: f32) -> Option<usize> {
    let radius: f32 = (x - DIAL_SIZE / 2.0).hypot(y - DIAL_SIZE / 2.0);
    RING_RADII
        .iter()
        .enumerate()
        .map(|(index, ring)| (index, (radius - ring).abs()))
        .filter(|(_, gap)| *gap <= RING_REACH)
        .min_by(|a, b| a.1.total_cmp(&b.1))
        .map(|(index, _)| index)
}

/// The ring after `current` when the keyboard moves by `delta` places, from
/// the outer ring to the inner one. With no ring, a move down picks the outer
/// ring and a move up picks the inner one. The move stops at both ends.
#[must_use]
pub fn step_ring(current: Option<usize>, delta: i32) -> usize {
    match current {
        Some(at) => {
            let moved: i64 = i64::try_from(at).unwrap_or(0) + i64::from(delta);
            usize::try_from(moved.max(0)).unwrap_or(0).min(2)
        }
        None if delta >= 0 => 0,
        None => 2,
    }
}

/// The strength of each ring while ring `picked` is picked: full for the
/// picked ring and `UNPICKED_ALPHA` for the others.
#[must_use]
pub fn ring_strengths(picked: usize) -> [f32; 3] {
    std::array::from_fn(|index| if index == picked { 1.0 } else { UNPICKED_ALPHA })
}

/// The center of the head dot of `ring`, or of its first dot when the ring has
/// no head, in pixels from the top-left corner of the dial.
#[must_use]
pub fn head_point(ring: &Ring) -> (f32, f32) {
    let head: usize = dot_kinds(ring, None)
        .iter()
        .position(|kind| *kind == Dot::Head)
        .unwrap_or(0);
    let (x, y) = dot_center(head, ring.dots, RING_RADII[ring.kind.index()]);
    (DIAL_SIZE / 2.0 + x, DIAL_SIZE / 2.0 + y)
}

/// The card of a ring: its name, the used share, and the measured rows. An
/// unavailable ring has em dashes and the reason as the note; a swap with no
/// swap space has the sentence of the panel as the note.
#[must_use]
pub fn ring_tip(ring: &Ring) -> TipContent {
    let wanted: &[&str] = match ring.kind {
        RingKind::Disk => &["Used", "Available", "Total", "Runway"],
        RingKind::Swap => &["Used", "Total"],
        RingKind::Pressure => &["State"],
    };
    let mut tip: TipContent = TipContent::new(ring.kind.name());
    if let Some(ppm) = ring.share_ppm {
        tip = tip.aside(share_percent_text(ppm));
    }
    let mut shown: usize = 0;
    for (label, value) in &ring.rows {
        if wanted.contains(label) {
            tip = tip.row(*label, value.clone());
            shown += 1;
        }
    }
    if ring.state == RingState::Unavailable {
        if shown == 0 {
            // The runway row exists only when the model measured it.
            for label in wanted.iter().filter(|l| **l != "Runway") {
                tip = tip.row(*label, UNAVAILABLE_TEXT);
            }
        }
        tip = tip.note(ring.detail.clone().unwrap_or_else(|| ring.note.clone()));
    } else if shown == 0 {
        tip = tip.note(ring.note.clone());
    }
    tip
}

/// The hover state that the dial keeps between frames.
struct DialHover {
    /// The ring under the pointer or the keyboard.
    mark: Option<usize>,
    /// Whether the keyboard set the mark.
    keyboard: bool,
    /// The strength of each ring.
    tween: Option<Tween>,
    /// The focus of the dial, for Tab and the arrow keys.
    handle: FocusHandle,
    /// The position of the dial in the window, set at each paint.
    origin: Rc<Cell<Point<Pixels>>>,
}

/// Sets the ring of the dial. It redraws the dial and calls `pick` only when
/// the ring changes.
fn set_ring(
    state: &Entity<DialHover>,
    mark: Option<usize>,
    keyboard: bool,
    pick: Option<&PickHandler>,
    window: &mut Window,
    app: &mut App,
) {
    let changed: bool = state.update(app, |s, cx| {
        if s.mark == mark {
            return false;
        }
        s.mark = mark;
        s.keyboard = keyboard && mark.is_some();
        cx.notify();
        true
    });
    if changed && let Some(handler) = pick {
        handler(mark, window, app);
    }
}

/// The inputs of one paint of the dial.
#[derive(Debug, Clone)]
struct DialPaint {
    model: DialModel,
    picked: usize,
    strengths: [f32; 3],
    sweep: Option<f32>,
    colors: DialColors,
    glow: bool,
    muted: bool,
}

#[expect(clippy::too_many_lines, reason = "one pass in paint order")]
fn paint_dial(paint: &DialPaint, bounds: Bounds<Pixels>, window: &mut Window) {
    let origin: Point<Pixels> = bounds.origin;
    let white: Hsla = tokens::white(1.0);
    let rest: f32 = if paint.muted { 0.6 } else { 1.0 };
    let rings: usize = paint.model.rings.len();
    let kinds: Vec<(usize, Vec<Dot>)> = paint
        .model
        .rings
        .iter()
        .enumerate()
        .map(|(index, ring)| {
            let progress: Option<f32> = paint
                .sweep
                .map(|overall| ring_progress(overall, index, rings));
            (index, dot_kinds(ring, progress))
        })
        .collect();
    // The dial face: tick dots and the start line, under the rings.
    for tick in 0..TICK_DOTS {
        let color: Hsla = if tick % 12 == 0 {
            paint.colors.muted
        } else {
            paint.colors.border
        };
        window.paint_quad(
            fill(
                dot_bounds(origin, dot_center(tick, TICK_DOTS, TICK_RADIUS), TICK_PX),
                color,
            )
            .corner_radii(Corners::all(px(TICK_PX / 2.0))),
        );
    }
    window.paint_quad(fill(
        Bounds::new(
            point(
                origin.x + px(DIAL_SIZE / 2.0 - 0.5),
                origin.y + px(DIAL_SIZE / 2.0 - START_OUTER),
            ),
            // design-lint: allow(chart geometry: the 1 px start tick of a dial)
            size(px(1.0), px(START_OUTER - START_INNER)),
        ),
        paint.colors.muted.opacity(rest),
    ));
    window.paint_quad(
        fill(
            dot_bounds(origin, (0.0, -START_OUTER), 4.0),
            paint.colors.muted.opacity(rest),
        )
        // design-lint: allow(chart geometry: the corner of a dial mark)
        .corner_radii(Corners::all(px(2.0))),
    );
    // The glow of the heads first: the dots cover it.
    if paint.glow {
        for (index, dots) in &kinds {
            let radius: f32 = RING_RADII[*index];
            let dot_count: usize = dots.len();
            for (dot, kind) in dots.iter().enumerate() {
                if *kind == Dot::Head {
                    let shadow: BoxShadow = BoxShadow {
                        color: tokens::white(0.5),
                        offset: Point::default(),
                        blur_radius: px(8.0),
                        spread_radius: px(0.0),
                        inset: false,
                    };
                    window.paint_drop_shadows(
                        dot_bounds(origin, dot_center(dot, dot_count, radius), DOT_PX),
                        Corners::all(px(DOT_PX / 2.0)),
                        &[shadow],
                    );
                }
            }
        }
    }
    for (index, dots) in &kinds {
        let ring: &Ring = &paint.model.rings[*index];
        let radius: f32 = RING_RADII[*index];
        let strength: f32 = paint.strengths[*index] * rest;
        for (dot, kind) in dots.iter().enumerate() {
            let base: Hsla = match ring.kind {
                RingKind::Disk => paint.colors.disk,
                RingKind::Swap => paint.colors.swap,
                RingKind::Pressure => paint
                    .colors
                    .sector(pressure_sector(dot, ring.dots).unwrap_or(0)),
            };
            let color: Hsla = match kind {
                Dot::Skip => continue,
                Dot::Empty => paint.colors.empty,
                Dot::Lit => lit_color(base).opacity(strength),
                Dot::Head => white.opacity(rest),
                Dot::Soft | Dot::Dim => base.opacity(0.28 * strength),
            };
            window.paint_quad(
                fill(
                    dot_bounds(origin, dot_center(dot, ring.dots, radius), DOT_PX),
                    color,
                )
                .corner_radii(Corners::all(px(DOT_PX / 2.0))),
            );
        }
    }
    // The next hour of the runway: dots of 2 px after the head of the disk
    // ring, in the ring color. Not during the sweep.
    if paint.sweep.is_none()
        && let Some(ring) = paint.model.rings.first()
        && let Some(view) = &ring.runway
        && let RingState::Used { lit, .. } = ring.state
    {
        let strength: f32 = if paint.picked == 0 {
            1.0
        } else {
            UNPICKED_ALPHA
        } * rest;
        let count: usize = view.next_hour_dots.min(ring.dots.saturating_sub(lit));
        for dot in lit..lit + count {
            window.paint_quad(
                fill(
                    dot_bounds(origin, dot_center(dot, ring.dots, RING_RADII[0]), 2.0),
                    paint.colors.disk.opacity(strength),
                )
                // design-lint: allow(chart geometry: the corner of a dial mark)
                .corner_radii(Corners::all(px(1.0))),
            );
        }
    }
    // The radial marker of the picked ring at its head: 1.5 px by 8 px,
    // painted as small squares along the radius.
    if let Some((_, dots)) = kinds.get(paint.picked)
        && let Some(head) = dots.iter().position(|kind| *kind == Dot::Head)
    {
        let radius: f32 = RING_RADII[paint.picked];
        for step in 0..8_u8 {
            let along: f32 = radius - 3.5 + f32::from(step);
            let (x, y): (f32, f32) = dot_center(head, dots.len(), along);
            window.paint_quad(
                fill(
                    dot_bounds(origin, (x, y), 1.5),
                    paint.colors.marker.opacity(rest),
                )
                // design-lint: allow(chart geometry: the corner of a dial mark)
                .corner_radii(Corners::all(px(0.5))),
            );
        }
    }
}

/// The dial as an element.
#[derive(IntoElement)]
pub struct HeadroomDial {
    model: DialModel,
    picked: Option<usize>,
    sweep: Option<f32>,
    muted: bool,
    hidden: Option<[bool; 3]>,
    on_pick: Option<PickHandler>,
    reduce_motion: bool,
    launch: Option<FocusTarget>,
}

impl std::fmt::Debug for HeadroomDial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeadroomDial").finish_non_exhaustive()
    }
}

impl HeadroomDial {
    /// Creates a dial for `model`.
    #[must_use]
    pub const fn new(model: DialModel) -> Self {
        Self {
            model,
            picked: None,
            sweep: None,
            muted: false,
            hidden: None,
            on_pick: None,
            reduce_motion: false,
            launch: None,
        }
    }

    /// Lets a launch request for `target` focus the dial and pick its ring.
    #[must_use]
    pub const fn launch_focus(mut self, target: FocusTarget) -> Self {
        self.launch = Some(target);
        self
    }

    /// Sets the handler of the ring under the pointer or the keyboard, the
    /// same one that the legend rows call: the index, or `None` when no ring.
    #[must_use]
    pub fn on_pick(mut self, f: impl Fn(Option<usize>, &mut Window, &mut App) + 'static) -> Self {
        self.on_pick = Some(Rc::new(f));
        self
    }

    /// With `reduce` true, ring changes apply in one step.
    #[must_use]
    pub const fn reduce_motion(mut self, reduce: bool) -> Self {
        self.reduce_motion = reduce;
        self
    }

    /// Sets which ring names are hidden. Compute them from the measured
    /// model with `names_hidden`, so an animation does not toggle a name.
    #[must_use]
    pub const fn hidden_names(mut self, hidden: [bool; 3]) -> Self {
        self.hidden = Some(hidden);
        self
    }

    /// Picks the ring `index` in place of the ring of the model.
    #[must_use]
    pub const fn picked(mut self, index: Option<usize>) -> Self {
        self.picked = index;
        self
    }

    /// The progress `0.0..=1.0` of the entry animation; `None` is the final
    /// state.
    #[must_use]
    pub const fn sweep(mut self, sweep: Option<f32>) -> Self {
        self.sweep = sweep;
        self
    }

    /// Draws the values muted, for stale data.
    #[must_use]
    pub const fn muted(mut self, muted: bool) -> Self {
        self.muted = muted;
        self
    }
}

impl RenderOnce for HeadroomDial {
    #[expect(clippy::too_many_lines, reason = "one build of the face and the texts")]
    fn render(self, window: &mut Window, cx: &mut App) -> impl IntoElement {
        let dark: bool = cx.theme().is_dark();
        let animate: bool = !(self.reduce_motion || cx.reduce_motion());
        let state: Entity<DialHover> =
            window.use_keyed_state("headroom-dial-hover", cx, |_, cx| DialHover {
                mark: None,
                keyboard: false,
                tween: None,
                handle: cx.focus_handle().tab_stop(true),
                origin: Rc::new(Cell::new(Point::default())),
            });
        let handle: FocusHandle = state.read(cx).handle.clone();
        let mut focused: bool = handle.is_focused(window);
        let picked: usize = self.picked.unwrap_or(self.model.picked).min(2);
        let label: String = self.model.label();
        let center: &Ring = &self.model.rings[picked];
        let value: SharedString = center.center_value.clone().into();
        let caption: SharedString = center.center_caption.clone().into();
        let center_state: RingState = center.state;
        let center_unavailable: bool = center_state == RingState::Unavailable;
        let colors: DialColors = DialColors::for_dark(dark);
        let mono: SharedString = cx.theme().mono_font_family.clone();
        let hidden: [bool; 3] = self.hidden.unwrap_or_else(|| names_hidden(&self.model));
        let mut face: Vec<gpui_kit::AnyElement> = Vec::new();
        for (index, text) in SCALE_LABELS.iter().enumerate() {
            let (x, y): (f32, f32) = dot_center(index * 12, TICK_DOTS, LABEL_RADIUS);
            face.push(
                div()
                    // A static name and the index: no text is made per frame.
                    .id(gpui_kit::ElementId::NamedInteger(
                        SharedString::new_static("dial-scale"),
                        u64::try_from(index).unwrap_or(u64::MAX),
                    ))
                    .absolute()
                    .left(px(DIAL_SIZE / 2.0 + x - 12.0))
                    .top(px(DIAL_SIZE / 2.0 + y - LABEL_LINE / 2.0))
                    .w(px(24.0))
                    .h(px(LABEL_LINE))
                    .flex()
                    .justify_center()
                    .font_family(mono.clone())
                    // design-lint: allow(the 10 px scale label of a dense chart)
                    .text_size(px(10.0))
                    .line_height(px(LABEL_LINE))
                    .text_color(colors.muted)
                    .child(*text)
                    .into_any_element(),
            );
        }
        for (index, ring) in self.model.rings.iter().enumerate() {
            if hidden[index] {
                continue;
            }
            let ring_color: Hsla = match ring.state {
                RingState::Pressure(level) => colors.sector(level_sector(level)),
                _ if ring.kind == RingKind::Swap => colors.swap,
                _ if ring.kind == RingKind::Disk => colors.disk,
                _ => colors.muted,
            };
            let color: Hsla = if index == picked {
                ring_color
            } else {
                colors.muted
            };
            face.push(
                div()
                    .id(gpui_kit::ElementId::NamedInteger(
                        SharedString::new_static("dial-name"),
                        u64::try_from(index).unwrap_or(u64::MAX),
                    ))
                    .absolute()
                    .right(px(DIAL_SIZE / 2.0 + 0.5 + NAME_GAP))
                    .top(px(DIAL_SIZE / 2.0 - RING_RADII[index] - LABEL_LINE / 2.0))
                    .h(px(LABEL_LINE))
                    .flex()
                    .justify_end()
                    .font_family(mono.clone())
                    // design-lint: allow(the 10 px scale label of a dense chart)
                    .text_size(px(10.0))
                    .line_height(px(LABEL_LINE))
                    .text_color(color)
                    .whitespace_nowrap()
                    .child(ring.kind.short_name())
                    .into_any_element(),
            );
        }
        if self
            .launch
            .is_some_and(|target| take_launch_focus(target, cx))
        {
            set_ring(
                &state,
                Some(picked),
                true,
                self.on_pick.as_ref(),
                window,
                cx,
            );
            let to_focus: FocusHandle = handle.clone();
            window.defer(cx, move |window, cx| window.focus(&to_focus, cx));
            // The focus follows after this frame; keep the mark meanwhile.
            focused = true;
        }
        let now: Instant = Instant::now();
        let target: [f32; 3] = ring_strengths(picked);
        let (mark, strengths, running, stale_keyboard): (Option<usize>, Vec<f32>, bool, bool) =
            state.update(cx, |s, _| {
                let stale_keyboard: bool = s.keyboard && !focused;
                if stale_keyboard {
                    s.mark = None;
                    s.keyboard = false;
                }
                let tween: &mut Tween = s
                    .tween
                    .get_or_insert_with(|| Tween::new(target.to_vec(), now));
                tween.retarget(target.to_vec(), now, animate);
                (
                    s.mark,
                    tween.value_at(now),
                    tween.running(now),
                    stale_keyboard,
                )
            });
        if running {
            window.request_animation_frame();
        }
        if stale_keyboard && let Some(handler) = self.on_pick.clone() {
            // Blur clears the pick; the screen is updated after this frame.
            window.defer(cx, move |window, app| handler(None, window, app));
        }
        let origin: Rc<Cell<Point<Pixels>>> = Rc::clone(&state.read(cx).origin);
        let tip: Option<ChartTip> = mark.and_then(|index| {
            let ring: &Ring = self.model.rings.get(index)?;
            let (x, y) = head_point(ring);
            Some(ChartTip::new(
                "headroom-dial-tip",
                ring_tip(ring),
                Bounds::new(
                    point(px(x - DOT_PX / 2.0), px(y - DOT_PX / 2.0)),
                    size(px(DOT_PX), px(DOT_PX)),
                ),
                origin.get(),
                animate,
            ))
        });
        let paint_origin: Rc<Cell<Point<Pixels>>> = Rc::clone(&origin);
        let move_origin: Rc<Cell<Point<Pixels>>> = Rc::clone(&origin);
        let move_state: Entity<DialHover> = state.clone();
        let move_pick: Option<PickHandler> = self.on_pick.clone();
        let leave_state: Entity<DialHover> = state.clone();
        let leave_pick: Option<PickHandler> = self.on_pick.clone();
        let key_state: Entity<DialHover> = state;
        let key_pick: Option<PickHandler> = self.on_pick.clone();
        let paint: DialPaint = DialPaint {
            model: self.model,
            picked,
            strengths: std::array::from_fn(|index| strengths.get(index).copied().unwrap_or(1.0)),
            sweep: self.sweep,
            colors,
            glow: glow::enabled(cx),
            muted: self.muted,
        };
        div()
            .id("headroom-dial")
            .role(Role::Image)
            .test_support()
            .aria_label(SharedString::from(label))
            .relative()
            .w(px(DIAL_SIZE))
            .h(px(DIAL_SIZE))
            .flex_shrink_0()
            .track_focus(&handle)
            // DESIGN.md section 9: the chart is one focus stop with the ring.
            .children(crate::ui::focus::focus_frame(
                &handle,
                window,
                Tokens::for_dark(dark),
                None,
            ))
            .child(crate::ui::focus::probe(&handle))
            .on_mouse_move(move |event, window, app| {
                let at: Point<Pixels> = event.position - move_origin.get();
                let ring: Option<usize> = ring_at(at.x.into(), at.y.into());
                set_ring(&move_state, ring, false, move_pick.as_ref(), window, app);
            })
            .on_hover(move |hovered, window, app| {
                let from_pointer: bool = !leave_state.read(app).keyboard;
                if !*hovered && from_pointer {
                    set_ring(&leave_state, None, false, leave_pick.as_ref(), window, app);
                }
            })
            .on_key_down(move |event, window, app| {
                let current: Option<usize> = key_state.read(app).mark;
                let next: Option<Option<usize>> = match event.keystroke.key.as_str() {
                    "down" => Some(Some(step_ring(current, 1))),
                    "up" => Some(Some(step_ring(current, -1))),
                    "escape" => Some(None),
                    _ => None,
                };
                if let Some(ring) = next {
                    set_ring(&key_state, ring, true, key_pick.as_ref(), window, app);
                    app.stop_propagation();
                }
            })
            .child(
                div().absolute().top_0().left_0().size_full().child(
                    canvas(
                        move |bounds: Bounds<Pixels>, _, _| paint_origin.set(bounds.origin),
                        move |bounds: Bounds<Pixels>, (), window: &mut Window, _: &mut App| {
                            paint_dial(&paint, bounds, window);
                        },
                    )
                    .size_full(),
                ),
            )
            .children(face)
            .child({
                let mut center_view = RingCenter::new(
                    "dial-center-value",
                    value,
                    caption,
                    // The inner ring: its diameter without the dot.
                    2.0 * RING_RADII[2] - DOT_PX,
                )
                .caption_id("dial-center-caption")
                .muted(self.muted || center_unavailable);
                if let RingState::Pressure(level) = center_state {
                    center_view = center_view.state(colors.sector(level_sector(level)));
                }
                center_view
            })
            .children(tip)
    }
}

type PickHandler = Rc<dyn Fn(Option<usize>, &mut Window, &mut App)>;

/// The element ids of the three legend rows.
pub const ROW_IDS: [&str; 3] = ["dial-row-disk", "dial-row-swap", "dial-row-pressure"];

/// The legend of the dial: one button row for each ring.
#[derive(IntoElement)]
pub struct DialLegend {
    model: DialModel,
    pill: (&'static str, Tone),
    muted: bool,
    on_pick: Option<PickHandler>,
    focus: Option<[FocusHandle; 3]>,
}

impl std::fmt::Debug for DialLegend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DialLegend").finish_non_exhaustive()
    }
}

impl DialLegend {
    /// Creates the legend. `pill` is the pressure state as a pill.
    #[must_use]
    pub fn new(model: DialModel, pill: (&'static str, Tone)) -> Self {
        Self {
            model,
            pill,
            muted: false,
            on_pick: None,
            focus: None,
        }
    }

    /// Draws the values muted, for stale data.
    #[must_use]
    pub const fn muted(mut self, muted: bool) -> Self {
        self.muted = muted;
        self
    }

    /// Sets the focus handles of the three row buttons, so the caller can
    /// read which row has the keyboard focus.
    #[must_use]
    pub fn focus_handles(mut self, handles: [FocusHandle; 3]) -> Self {
        self.focus = Some(handles);
        self
    }

    /// Sets the handler for the hover or the activation of a row; it gets
    /// the index of the ring, and `None` when the pointer leaves.
    #[must_use]
    pub fn on_pick(mut self, f: impl Fn(Option<usize>, &mut Window, &mut App) + 'static) -> Self {
        self.on_pick = Some(Rc::new(f));
        self
    }
}

impl RenderOnce for DialLegend {
    #[expect(clippy::too_many_lines, reason = "one build of the three rows")]
    fn render(self, _window: &mut Window, cx: &mut App) -> impl IntoElement {
        let dark: bool = cx.theme().is_dark();
        let tokens: &Tokens = Tokens::for_dark(dark);
        let colors: DialColors = DialColors::for_dark(dark);
        let mono: SharedString = cx.theme().mono_font_family.clone();
        let muted: Hsla = to_hsla(tokens.muted_foreground);
        let value_color: Hsla = if self.muted {
            muted
        } else {
            to_hsla(tokens.foreground)
        };
        let sans: SharedString = cx.theme().font_family.clone();
        // The name column is as wide as the widest name (about 7 px a letter at 13 px).
        let name_width: f32 = self
            .model
            .rings
            .iter()
            .map(|ring| ring.kind.name().chars().count())
            .max()
            .map_or(0.0, |count| count_f32(count) * 7.0);
        let mut rows = v_flex().gap(tokens::SPACE_3).min_w(px(0.0));
        for (index, ring) in self.model.rings.iter().enumerate() {
            let swatch: Hsla = match ring.kind {
                RingKind::Disk => colors.disk,
                RingKind::Swap => colors.swap,
                RingKind::Pressure => match ring.state {
                    RingState::Pressure(level) => colors.sector(level_sector(level)),
                    _ => muted,
                },
            };
            let label: String = match &ring.detail {
                Some(detail) => format!("{}: {}, {detail}", ring.kind.name(), ring.value),
                None => format!("{}: {}", ring.kind.name(), ring.value),
            };
            let hover: Option<PickHandler> = self.on_pick.clone();
            let click: Option<PickHandler> = self.on_pick.clone();
            // The whole row is the target: an empty button covers it, so the
            // click and the keyboard focus pick the ring.
            let mut target = Button::new(SharedString::from(format!("{}-button", ROW_IDS[index])))
                .accessibility_label(label.clone())
                .ghost()
                .absolute()
                .top_0()
                .left_0()
                .size_full()
                .on_click(move |_, window, cx| {
                    if let Some(pick) = &click {
                        pick(Some(index), window, cx);
                    }
                });
            if let Some(handles) = &self.focus {
                target = target.track_focus(&handles[index]);
            }
            let value: gpui_kit::AnyElement = if ring.kind == RingKind::Pressure {
                StatusPill::new(self.pill.0, self.pill.1)
                    .id("pressure-pill")
                    .into_any_element()
            } else if let Some((used, total)) = ring.value.split_once(" used of ") {
                h_flex()
                    .items_baseline()
                    .gap(tokens::SPACE_1)
                    .text_size(tokens::TEXT_CAPTION)
                    .child(
                        div()
                            .font_family(mono.clone())
                            .text_color(value_color)
                            .child(used.to_owned()),
                    )
                    .child(
                        div()
                            .font_family(sans.clone())
                            .text_color(muted)
                            .child("used of"),
                    )
                    .child(
                        div()
                            .font_family(mono.clone())
                            .text_color(value_color)
                            .child(total.to_owned()),
                    )
                    .into_any_element()
            } else if ring.value == UNAVAILABLE_TEXT {
                div()
                    .font_family(mono.clone())
                    .text_size(tokens::TEXT_CAPTION)
                    .text_color(value_color)
                    .child(ring.value.clone())
                    .into_any_element()
            } else {
                div()
                    .font_family(sans.clone())
                    .text_size(tokens::TEXT_CAPTION)
                    .text_color(value_color)
                    .child(ring.value.clone())
                    .into_any_element()
            };
            let detail: Option<SharedString> = ring.detail.clone().map(Into::into);
            rows = rows.child(
                v_flex()
                    .id(ROW_IDS[index])
                    .test_support()
                    .aria_label(SharedString::from(label))
                    .relative()
                    .gap(tokens::SPACE_1)
                    .on_hover(move |hovered, window, cx| {
                        if let Some(pick) = &hover {
                            pick(hovered.then_some(index), window, cx);
                        }
                    })
                    .child(
                        h_flex()
                            .items_center()
                            .child(
                                div()
                                    .size(px(COLOR_DOT))
                                    .flex_shrink_0()
                                    .rounded_full()
                                    .bg(swatch),
                            )
                            .child(
                                div()
                                    .ml(tokens::SPACE_2)
                                    .w(px(name_width))
                                    .flex_shrink_0()
                                    .text_size(tokens::TEXT_DATA)
                                    .whitespace_nowrap()
                                    .child(ring.kind.name()),
                            )
                            .child(div().ml(tokens::SPACE_3).child(value)),
                    )
                    .children(detail.map(|text| {
                        div()
                            .ml(px(COLOR_DOT) + tokens::SPACE_2)
                            .text_size(tokens::TEXT_CAPTION)
                            .text_color(muted)
                            .child(text)
                    }))
                    .child(target),
            );
        }
        rows
    }
}

/// The diameter of the color dot of a legend row, in pixels.
const COLOR_DOT: f32 = 8.0;

#[expect(
    clippy::cast_precision_loss,
    reason = "a name length is far below 2^24"
)]
const fn count_f32(count: usize) -> f32 {
    count as f32
}

/// The detail panel of one ring: the name and the headline value, the rows,
/// and one sentence. It is an inset and has no control.
#[derive(IntoElement, Debug)]
pub struct DialDetail {
    ring: Ring,
    muted: bool,
}

impl DialDetail {
    /// Creates the panel for `ring`.
    #[must_use]
    pub const fn new(ring: Ring) -> Self {
        Self { ring, muted: false }
    }

    /// Draws the values muted, for stale data.
    #[must_use]
    pub const fn muted(mut self, muted: bool) -> Self {
        self.muted = muted;
        self
    }
}

impl RenderOnce for DialDetail {
    fn render(self, _window: &mut Window, cx: &mut App) -> impl IntoElement {
        let tokens: &Tokens = Tokens::for_dark(cx.theme().is_dark());
        let mono: SharedString = cx.theme().mono_font_family.clone();
        let muted: Hsla = to_hsla(tokens.muted_foreground);
        let value_color: Hsla = if self.muted {
            muted
        } else {
            to_hsla(tokens.foreground)
        };
        let label: SharedString = self.ring.detail_label().into();
        let mut rows = v_flex().gap(tokens::SPACE_1);
        for (name, value) in &self.ring.rows {
            rows = rows.child(
                h_flex()
                    .justify_between()
                    .gap(tokens::SPACE_2)
                    .child(
                        div()
                            .text_size(tokens::TEXT_CAPTION)
                            .text_color(muted)
                            .child(*name),
                    )
                    .child(
                        div()
                            .font_family(mono.clone())
                            .text_size(tokens::TEXT_CAPTION)
                            .text_color(value_color)
                            .child(value.clone()),
                    ),
            );
        }
        div()
            .id("dial-detail")
            .role(Role::Group)
            .test_support()
            .aria_label(label)
            .child(
                Inset::new().child(
                    v_flex()
                        .gap(tokens::SPACE_2)
                        .child(
                            h_flex()
                                .justify_between()
                                .items_baseline()
                                .gap(tokens::SPACE_2)
                                .child(
                                    div()
                                        .text_size(tokens::TEXT_DATA)
                                        .font_weight(FontWeight::MEDIUM)
                                        .child(self.ring.kind.name()),
                                )
                                .child(
                                    div()
                                        .font_family(mono.clone())
                                        .text_size(tokens::TEXT_CAPTION)
                                        .text_color(value_color)
                                        .child(self.ring.detail_headline()),
                                ),
                        )
                        .child(rows)
                        .child(
                            div()
                                .text_size(tokens::TEXT_CAPTION)
                                .text_color(muted)
                                .child(self.ring.note.clone()),
                        ),
                ),
            )
    }
}

/// The key below the dial: a lit dot, a soft dot, and an empty dot.
#[derive(IntoElement, Debug, Default)]
pub struct DialKey;

impl RenderOnce for DialKey {
    fn render(self, _window: &mut Window, cx: &mut App) -> impl IntoElement {
        let dark: bool = cx.theme().is_dark();
        let colors: DialColors = DialColors::for_dark(dark);
        let mut row = h_flex()
            .id("dial-key")
            .test_support()
            .aria_label("Key: Used, Reclaimable, Empty")
            .gap(tokens::SPACE_3)
            .items_center()
            .text_size(tokens::TEXT_OVERLINE)
            .text_color(colors.muted);
        let marks: [(&str, Hsla, Option<Hsla>); 3] = [
            ("Used", lit_color(colors.disk), None),
            (
                "Reclaimable",
                colors.disk.opacity(0.28),
                Some(colors.disk.opacity(0.7)),
            ),
            ("Empty", colors.empty, Some(colors.muted)),
        ];
        for (text, color, outline) in marks {
            row = row.child(
                h_flex()
                    .gap(tokens::SPACE_1)
                    .items_center()
                    .child({
                        let dot = div()
                            .size(px(DOT_PX))
                            .flex_shrink_0()
                            .rounded_full()
                            .bg(color);
                        match outline {
                            Some(outline) => dot.border_1().border_color(outline),
                            None => dot,
                        }
                    })
                    .child(text),
            );
        }
        row
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;

    const GB: u64 = 1_000_000_000;

    fn host() -> HostSnapshot {
        HostSnapshot {
            captured_at: SystemTime::UNIX_EPOCH,
            utc_offset: None,
            volume_name: None,
            disk_total: Measured::Value(512 * GB),
            disk_available: Measured::Value(256 * GB),
            disk_free: Measured::Value(200 * GB),
            pressure: Measured::Value(PressureLevel::Normal),
            memory_total: Measured::Value(32 * GB),
            swap_used: Measured::Value(GB),
            swap_total: Measured::Value(4 * GB),
            source: "test",
        }
    }

    fn lit(ring: &Ring) -> usize {
        dot_kinds(ring, None)
            .iter()
            .filter(|d| matches!(d, Dot::Lit | Dot::Head))
            .count()
    }

    #[test]
    fn lit_dots_rounds_and_keeps_the_edges() {
        assert_eq!(lit_dots(0, 100, 96), 0);
        assert_eq!(lit_dots(1, 1_000_000, 96), 1, "a tiny value shows one dot");
        assert_eq!(lit_dots(50, 100, 96), 48);
        assert_eq!(
            lit_dots(999_999, 1_000_000, 96),
            95,
            "never full below full"
        );
        assert_eq!(lit_dots(100, 100, 96), 96);
        assert_eq!(lit_dots(5, 0, 96), 0);
    }

    #[test]
    fn disk_ring_has_used_and_soft_parts() {
        let model = dial_model(&host());
        let RingState::Used { lit, soft } = model.rings[0].state else {
            panic!("disk ring is not a used ring")
        };
        assert_eq!(lit, 48);
        assert!(soft > 0 && lit + soft <= 96, "{soft}");
        assert!(model.rings[0].detail.is_none(), "the soft part is a row");
        assert!(
            model.rings[0]
                .rows
                .contains(&("Reclaimable", "56.0 GB".to_owned()))
        );
        let kinds = dot_kinds(&model.rings[0], None);
        assert_eq!(kinds[lit - 1], Dot::Head);
        assert_eq!(kinds[lit], Dot::Soft);
        assert_eq!(kinds[lit + 1], Dot::Empty, "each second dot is soft");
    }

    #[test]
    fn no_soft_part_when_free_is_unknown() {
        let mut snapshot = host();
        snapshot.disk_free = Measured::Unavailable("x".into());
        let model = dial_model(&snapshot);
        assert!(matches!(
            model.rings[0].state,
            RingState::Used { soft: 0, .. }
        ));
        assert!(model.rings[0].detail.is_none());
    }

    #[test]
    fn unavailable_ring_draws_each_second_dot_and_a_dash() {
        let mut snapshot = host();
        snapshot.disk_total = Measured::Unavailable("no total".into());
        let model = dial_model(&snapshot);
        let ring = &model.rings[0];
        assert_eq!(ring.value, "\u{2014}");
        assert_eq!(ring.detail.as_deref(), Some("no total"));
        let kinds = dot_kinds(ring, None);
        assert_eq!(kinds.iter().filter(|d| **d == Dot::Empty).count(), 48);
        assert_eq!(kinds.iter().filter(|d| **d == Dot::Skip).count(), 48);
        assert!(!model.label().contains("0 B"), "{}", model.label());
    }

    #[test]
    fn swap_total_zero_has_no_lit_dot_and_says_so() {
        let mut snapshot = host();
        snapshot.swap_used = Measured::Value(0);
        snapshot.swap_total = Measured::Value(0);
        let model = dial_model(&snapshot);
        assert_eq!(lit(&model.rings[1]), 0);
        assert!(model.rings[1].value.contains("No swap space"));
        snapshot.swap_used = Measured::Value(5);
        let model = dial_model(&snapshot);
        assert_eq!(model.rings[1].state, RingState::Unavailable);
    }

    #[test]
    fn a_full_disk_lights_every_dot() {
        let mut snapshot = host();
        snapshot.disk_available = Measured::Value(0);
        snapshot.disk_free = Measured::Value(0);
        let model = dial_model(&snapshot);
        assert_eq!(lit(&model.rings[0]), 96);
    }

    #[test]
    fn pressure_sectors_have_a_gap_of_one_dot() {
        let bounds = sector_bounds(64);
        assert_eq!(bounds, [(0, 21), (22, 42), (43, 63)]);
        assert_eq!(pressure_sector(21, 64), None);
        assert_eq!(pressure_sector(63, 64), None);
        assert_eq!(pressure_sector(22, 64), Some(1));
    }

    #[test]
    fn pressure_ring_lights_the_current_sector_and_dims_the_lower_ones() {
        let mut snapshot = host();
        snapshot.pressure = Measured::Value(PressureLevel::Critical);
        let model = dial_model(&snapshot);
        let kinds = dot_kinds(&model.rings[2], None);
        assert_eq!(kinds[0], Dot::Dim);
        assert_eq!(kinds[30], Dot::Dim);
        assert_eq!(kinds[43], Dot::Lit);
        assert_eq!(kinds[62], Dot::Head);
        assert_eq!(kinds[21], Dot::Skip);
        let normal = dial_model(&host());
        let kinds = dot_kinds(&normal.rings[2], None);
        assert_eq!(kinds[20], Dot::Head);
        assert_eq!(kinds[30], Dot::Empty);
    }

    #[test]
    fn the_pick_follows_pressure_then_the_largest_share() {
        let mut snapshot = host();
        // Disk 50%, swap 25%: disk.
        assert_eq!(dial_model(&snapshot).picked, 0);
        snapshot.swap_used = Measured::Value(3 * GB);
        assert_eq!(dial_model(&snapshot).picked, 1);
        snapshot.pressure = Measured::Value(PressureLevel::Warning);
        assert_eq!(dial_model(&snapshot).picked, 2);
        // Only pressure is measured and normal: the pressure ring.
        snapshot.pressure = Measured::Value(PressureLevel::Normal);
        snapshot.disk_total = Measured::Unavailable("x".into());
        snapshot.swap_used = Measured::Unavailable("x".into());
        assert_eq!(dial_model(&snapshot).picked, 2);
        snapshot.pressure = Measured::Unavailable("x".into());
        assert_eq!(dial_model(&snapshot).picked, 0);
    }

    #[test]
    fn a_ring_without_capacity_or_share_does_not_win_the_pick() {
        let mut snapshot = host();
        // Swap has no capacity; disk is measured: disk wins, not ring 1.
        snapshot.swap_used = Measured::Value(0);
        snapshot.swap_total = Measured::Value(0);
        snapshot.disk_available = Measured::Value(512 * GB - GB);
        assert_eq!(dial_model(&snapshot).picked, 0);
        // Disk unavailable, swap with no capacity, pressure measured: pressure.
        snapshot.disk_total = Measured::Unavailable("x".into());
        assert_eq!(dial_model(&snapshot).picked, 2);
        // Pressure unavailable too: the first measured ring is swap (share 0).
        snapshot.pressure = Measured::Unavailable("x".into());
        assert_eq!(dial_model(&snapshot).picked, 1);
        // A swap with a share beats a disk with share 0.
        snapshot.disk_total = Measured::Value(512 * GB);
        snapshot.disk_available = Measured::Value(512 * GB);
        snapshot.swap_total = Measured::Value(4 * GB);
        snapshot.swap_used = Measured::Value(GB);
        assert_eq!(dial_model(&snapshot).picked, 1);
        // All shares are 0 and pressure is measured: pressure.
        snapshot.swap_used = Measured::Value(0);
        snapshot.pressure = Measured::Value(PressureLevel::Normal);
        assert_eq!(dial_model(&snapshot).picked, 2);
    }

    #[test]
    fn the_count_eases_from_the_old_to_the_new_value() {
        assert_eq!(eased_count(10, 50, 0.0), 10, "start");
        let middle: usize = eased_count(10, 50, 0.3);
        assert!(middle > 10 && middle < 50, "{middle}");
        assert_eq!(eased_count(10, 50, 1.0), 50, "end");
        assert_eq!(eased_count(10, 50, 2.0), 50, "past the end");
        assert_eq!(eased_count(7, 7, 0.4), 7, "equal values");
        let down: usize = eased_count(50, 10, 0.3);
        assert!(down < 50 && down > 10, "shrink {down}");
        assert_eq!(eased_count(50, 10, 0.0), 50);
        assert_eq!(eased_count(50, 10, 1.0), 10);
    }

    #[test]
    fn the_head_move_runs_for_the_front_ease_and_ends_at_the_target() {
        let t0: Instant = Instant::now();
        let mut head: HeadMove = HeadMove::default();
        head.observe([Some(10), Some(5), None], t0, true);
        assert_eq!(head.shown(t0), ([Some(10), Some(5), None], false), "first");
        head.observe([Some(40), Some(5), None], t0, true);
        let (mid, running) = head.shown(t0 + motion::FRONT_EASE / 4);
        assert!(running);
        assert!(mid[0].is_some_and(|v| v > 10 && v < 40), "{mid:?}");
        assert_eq!(mid[1], Some(5));
        let (end, running) = head.shown(t0 + motion::FRONT_EASE);
        assert_eq!((end[0], running), (Some(40), false));
        // Without transitions the count applies at once.
        head.observe([Some(20), Some(5), None], t0, false);
        assert_eq!(head.shown(t0), ([Some(20), Some(5), None], false));
    }

    #[test]
    fn lit_counts_replace_only_used_rings() {
        let model = dial_model(&host());
        let shown = with_lit_counts(&model, [Some(10), None, Some(3)]);
        assert_eq!(lit_of(&shown.rings[0]), Some(10));
        assert_eq!(lit_of(&shown.rings[1]), lit_of(&model.rings[1]));
        assert_eq!(shown.rings[2].state, model.rings[2].state);
    }

    #[test]
    fn the_center_follows_the_picked_ring() {
        let model = dial_model(&host());
        assert_eq!(model.rings[0].center_value, "256.0 GB");
        assert_eq!(model.rings[2].center_value, "Normal");
        assert_eq!(model.rings[1].center_caption, "Swap used");
    }

    #[test]
    fn the_sweep_scales_the_lit_count_and_ends_at_the_final_state() {
        let model = dial_model(&host());
        let full: usize = lit(&model.rings[0]);
        let half: usize = dot_kinds(&model.rings[0], Some(0.5))
            .iter()
            .filter(|d| matches!(d, Dot::Lit | Dot::Head))
            .count();
        assert!(half < full && half > 0, "{half} {full}");
        assert_eq!(
            dot_kinds(&model.rings[0], Some(1.0)),
            dot_kinds(&model.rings[0], None)
        );
        assert!(
            dot_kinds(&model.rings[0], Some(0.0))
                .iter()
                .all(|d| *d == Dot::Empty)
        );
    }

    #[test]
    fn the_rings_enter_one_after_the_other() {
        assert_eq!(ring_progress(0.0, 0, 3), 0.0);
        assert!(ring_progress(0.3, 0, 3) > ring_progress(0.3, 2, 3));
        assert!((ring_progress(1.0, 2, 3) - 1.0).abs() < 1e-6);
        assert_eq!(sweep_total(3), motion::SLOW + RING_STAGGER * 2);
    }

    #[test]
    fn the_first_dot_is_at_the_top_and_the_ring_runs_clockwise() {
        let (x, y) = dot_center(0, 96, 90.0);
        assert!(x.abs() < 1e-3 && (y + 90.0).abs() < 1e-3);
        let (x, _) = dot_center(24, 96, 90.0);
        assert!((x - 90.0).abs() < 1e-3, "a quarter turn is at the right");
    }

    #[test]
    fn the_detail_rows_follow_the_ring_and_never_show_zero_for_unknown() {
        let model = dial_model(&host());
        let labels = |ring: &Ring| ring.rows.iter().map(|r| r.0).collect::<Vec<_>>();
        assert_eq!(
            labels(&model.rings[0]),
            ["Used", "Available", "Free", "Reclaimable", "Total"]
        );
        assert_eq!(labels(&model.rings[1]), ["Used", "Total"]);
        assert_eq!(labels(&model.rings[2]), ["State", "Source"]);
        assert_eq!(model.rings[2].rows[1].1, "test");
        let mut snapshot = host();
        snapshot.disk_free = Measured::Unavailable("x".into());
        snapshot.swap_used = Measured::Unavailable("x".into());
        snapshot.pressure = Measured::Unavailable("x".into());
        let model = dial_model(&snapshot);
        assert_eq!(model.rings[0].rows[2].1, "\u{2014}");
        assert_eq!(model.rings[0].rows[3].1, "\u{2014}");
        assert_eq!(model.rings[1].rows[0].1, "\u{2014}");
        assert_eq!(model.rings[2].rows[0].1, "\u{2014}");
        for ring in &model.rings {
            assert!(
                !ring.detail_label().contains("0 B"),
                "{}",
                ring.detail_label()
            );
        }
    }

    #[test]
    fn a_swap_without_space_has_no_row_and_the_note_says_why() {
        let mut snapshot = host();
        snapshot.swap_used = Measured::Value(0);
        snapshot.swap_total = Measured::Value(0);
        let model = dial_model(&snapshot);
        assert_eq!(model.rings[1].rows, Vec::new());
        assert!(model.rings[1].note.contains("no swap space"));
    }

    #[test]
    fn the_sentences_name_what_each_ring_shows() {
        let model = dial_model(&host());
        assert_eq!(
            model.rings[0].note,
            "The share of the startup volume that is in use."
        );
        assert_eq!(model.rings[1].note, "The swap space that the system uses.");
        assert_eq!(
            model.rings[2].note,
            "The memory pressure state that the system reports."
        );
    }

    #[test]
    fn a_name_hides_when_a_lit_dot_reaches_it() {
        let model = dial_model(&host());
        assert!(!(0..3).any(|i| name_hidden(&model, i)), "half-full rings");
        let mut snapshot = host();
        snapshot.disk_available = Measured::Value(512 * GB / 50);
        snapshot.disk_free = Measured::Value(0);
        let model = dial_model(&snapshot);
        assert!(name_hidden(&model, 0), "a ring at 98% reaches its name");
        let (left, _, right, _) = name_box(2);
        assert!(left < right && right < 0.0, "the name is left of the line");
    }

    #[test]
    fn the_scale_labels_sit_at_the_quarter_turns() {
        let (x, y) = dot_center(12, TICK_DOTS, LABEL_RADIUS);
        assert!((x - LABEL_RADIUS).abs() < 1e-3 && y.abs() < 1e-3);
        assert_eq!(SCALE_LABELS, ["0", "25", "50", "75"]);
    }

    #[test]
    fn a_volume_of_no_capacity_has_only_dashes() {
        let mut snapshot = host();
        snapshot.disk_total = Measured::Value(0);
        snapshot.disk_available = Measured::Value(0);
        let model = dial_model(&snapshot);
        assert_eq!(model.rings[0].state, RingState::Unavailable);
        assert_eq!(model.rings[0].rows.len(), 5);
        assert!(model.rings[0].rows.iter().all(|(_, v)| v == "\u{2014}"));
        assert!(!model.rings[0].detail_label().contains("0 B"));
    }

    #[test]
    fn a_swap_without_space_has_no_share_and_the_headline_is_the_center() {
        let mut snapshot = host();
        snapshot.swap_used = Measured::Value(0);
        snapshot.swap_total = Measured::Value(0);
        let model = dial_model(&snapshot);
        assert_eq!(model.rings[1].share_ppm, None);
        assert_eq!(model.rings[1].detail_headline(), "None");
        assert_eq!(model.picked, 0, "the pick is the disk ring");
    }

    #[test]
    fn a_share_text_is_zero_only_for_zero_and_full_only_for_full() {
        assert_eq!(share_percent_text(share_ppm(0, 100)), "0%");
        assert_eq!(share_percent_text(share_ppm(1, 1_000_000_000)), "<1%");
        assert_eq!(share_percent_text(share_ppm(49, 100)), "49%");
        assert_eq!(
            share_percent_text(share_ppm(999_999_999, 1_000_000_000)),
            "99%"
        );
        assert_eq!(share_percent_text(share_ppm(100, 100)), "100%");
        let mut snapshot = host();
        snapshot.disk_available = Measured::Value(512 * GB - 1);
        assert_eq!(dial_model(&snapshot).rings[0].detail_headline(), "<1% used");
    }

    #[test]
    fn the_hidden_names_come_from_the_model_that_is_given() {
        let mut snapshot = host();
        snapshot.disk_available = Measured::Value(512 * GB / 50);
        snapshot.disk_free = Measured::Value(0);
        let measured = dial_model(&snapshot);
        let shown = with_lit_counts(&measured, [Some(10), Some(5), None]);
        assert_ne!(names_hidden(&measured), names_hidden(&shown));
        let flags = names_hidden(&measured);
        assert_eq!(
            HeadroomDial::new(shown).hidden_names(flags).hidden,
            Some(flags)
        );
    }

    #[test]
    fn the_pointer_picks_a_ring_within_six_pixels_of_its_radius() {
        let c: f32 = DIAL_SIZE / 2.0;
        // On the top of each ring, and 6 px off.
        for (index, radius) in RING_RADII.iter().enumerate() {
            assert_eq!(ring_at(c, c - radius), Some(index));
            assert_eq!(ring_at(c, c - radius - 6.0), Some(index));
            assert_eq!(ring_at(c + radius + 5.0, c), Some(index));
        }
        // The center, the gap between rings, and the outside pick nothing.
        assert_eq!(ring_at(c, c), None);
        assert_eq!(ring_at(c, c - 40.0), None);
        assert_eq!(ring_at(c, c - 83.0), None);
        assert_eq!(ring_at(c, c - 100.0), None);
        assert_eq!(ring_at(0.0, 0.0), None);
    }

    #[test]
    fn the_nearest_ring_wins_where_two_are_in_reach() {
        let c: f32 = DIAL_SIZE / 2.0;
        // 84 px is 6 px from the outer ring and 8 px from the middle one.
        assert_eq!(ring_at(c, c - 84.0), Some(0));
        assert_eq!(ring_at(c, c - 82.0), Some(1));
    }

    #[test]
    fn the_keyboard_steps_between_rings_and_stops_at_the_ends() {
        assert_eq!(step_ring(None, 1), 0);
        assert_eq!(step_ring(None, -1), 2);
        assert_eq!(step_ring(Some(0), 1), 1);
        assert_eq!(step_ring(Some(2), 1), 2);
        assert_eq!(step_ring(Some(0), -1), 0);
    }

    #[test]
    fn the_picked_ring_is_full_and_the_others_are_at_55_percent() {
        assert_eq!(ring_strengths(1), [UNPICKED_ALPHA, 1.0, UNPICKED_ALPHA]);
    }

    fn spoken(ring: usize, host: &HostSnapshot) -> String {
        ring_tip(&dial_model(host).rings[ring]).spoken()
    }

    #[test]
    fn the_cards_of_a_healthy_host_state_the_measured_rows_only() {
        let host = host();
        let disk = ring_tip(&dial_model(&host).rings[0]);
        assert_eq!(disk.title, "Disk");
        assert!(disk.aside.is_some());
        let labels: Vec<&str> = disk.rows.iter().map(|r| r.label.as_str()).collect();
        assert_eq!(labels, ["Used", "Available", "Total"]);
        assert!(disk.note.is_none());
        let swap = ring_tip(&dial_model(&host).rings[1]);
        let labels: Vec<&str> = swap.rows.iter().map(|r| r.label.as_str()).collect();
        assert_eq!(labels, ["Used", "Total"]);
        let pressure = ring_tip(&dial_model(&host).rings[2]);
        assert_eq!(pressure.rows.len(), 1);
        assert_eq!(pressure.rows[0].label, "State");
        assert_eq!(pressure.rows[0].value, "Normal");
    }

    #[test]
    fn an_unavailable_ring_has_em_dashes_and_its_reason_and_no_zero() {
        let mut host = host();
        host.disk_total = Measured::Unavailable("no volume".to_owned());
        host.disk_available = Measured::Unavailable("no volume".to_owned());
        let text = spoken(0, &host);
        assert!(!text.contains("0 B"), "{text}");
        let tip = ring_tip(&dial_model(&host).rings[0]);
        assert!(tip.rows.iter().all(|r| r.value == UNAVAILABLE_TEXT));
        assert!(tip.note.as_deref().is_some_and(|n| n.contains("no volume")));
    }

    #[test]
    fn a_host_without_swap_space_has_the_sentence_as_the_note() {
        let mut host = host();
        host.swap_used = Measured::Value(0);
        host.swap_total = Measured::Value(0);
        let tip = ring_tip(&dial_model(&host).rings[1]);
        assert_eq!(tip.rows.len(), 0);
        assert_eq!(
            tip.note.as_deref(),
            Some("The system has no swap space, so the panel has no row.")
        );
    }

    #[test]
    fn the_card_anchors_at_the_head_dot_of_the_ring() {
        let model = dial_model(&host());
        let (x, y) = head_point(&model.rings[0]);
        let radius = (x - DIAL_SIZE / 2.0).hypot(y - DIAL_SIZE / 2.0);
        assert!((radius - RING_RADII[0]).abs() < 0.01);
    }
}
