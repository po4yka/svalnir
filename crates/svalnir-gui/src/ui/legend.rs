//! The legend of a segmented chart: one button row for each segment.

use crate::{
    theme::tokens::{self, Tokens, to_hsla},
    ui::row_actions::{ExcludeHandler, fixed, path_keys, path_menu, path_menu_with_exclude},
};
use gpui_kit::{
    AnyElement, App, Hsla, IntoElement, ParentElement as _, RenderOnce, SharedString, Styled as _,
    TestSupportExt as _, Window,
    component::{
        ActiveTheme as _, Icon, IconName,
        button::{Button, ButtonVariants as _},
        h_flex, v_flex,
    },
    div,
    prelude::*,
    px,
};
use std::{path::PathBuf, rc::Rc};

/// Width from which the legend has two columns.
pub const TWO_COLUMN_WIDTH: f32 = 520.0;

/// One legend row.
#[derive(Debug, Clone)]
pub struct LegendRow {
    /// The name.
    pub name: SharedString,
    /// The size text.
    pub size: SharedString,
    /// The color of the square.
    pub color: Hsla,
    /// Whether the row can be activated (a directory).
    pub activatable: bool,
    /// The density as text, such as "64% dense"; shown before the size.
    pub density: Option<SharedString>,
    /// The change since an earlier scan as signed text, with whether the
    /// item is larger (`foreground`) or smaller (`muted-foreground`).
    pub delta: Option<(SharedString, bool)>,
    pub reclaim: Option<SharedString>,
}

/// The number of columns for a width.
#[must_use]
pub fn columns_for(width: f32) -> usize {
    if width >= TWO_COLUMN_WIDTH { 2 } else { 1 }
}

type Select = Rc<dyn Fn(usize, &mut Window, &mut App)>;
type Hover = Rc<dyn Fn(Option<usize>, &mut Window, &mut App)>;

/// The legend.
#[derive(IntoElement)]
pub struct Legend {
    rows: Vec<LegendRow>,
    width: f32,
    id: SharedString,
    on_select: Option<Select>,
    on_hover: Option<Hover>,
    highlight: Option<usize>,
    paths: Vec<Option<PathBuf>>,
    exclude: Option<ExcludeHandler>,
}

impl std::fmt::Debug for Legend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Legend")
            .field("rows", &self.rows.len())
            .finish_non_exhaustive()
    }
}

impl Legend {
    /// Creates the legend for a container of `width` pixels.
    pub fn new(rows: Vec<LegendRow>, width: f32, id: impl Into<SharedString>) -> Self {
        Self {
            rows,
            width,
            id: id.into(),
            on_select: None,
            on_hover: None,
            highlight: None,
            paths: Vec::new(),
            exclude: None,
        }
    }

    /// Sets the handler for the activation of a directory row.
    #[must_use]
    pub fn on_select(mut self, f: impl Fn(usize, &mut Window, &mut App) + 'static) -> Self {
        self.on_select = Some(Rc::new(f));
        self
    }

    /// Shows the hover style on the row at `index`: the row of the segment that
    /// the pointer or the keyboard has on the chart.
    #[must_use]
    pub const fn highlight(mut self, index: Option<usize>) -> Self {
        self.highlight = index;
        self
    }

    /// Sets the path of each row, by index. A row with a path gets the row
    /// actions "Show in Finder" and "Copy path" (`DESIGN.md` §4); a row
    /// with no path, such as "Other", gets none.
    #[must_use]
    pub fn paths(mut self, paths: Vec<Option<PathBuf>>) -> Self {
        self.paths = paths;
        self
    }

    /// Sets the handler of "Exclude", which the row menu of a row with a
    /// path then has after the path group (`DESIGN.md` §4, "Row menu").
    #[must_use]
    pub fn on_exclude(mut self, handler: ExcludeHandler) -> Self {
        self.exclude = Some(handler);
        self
    }

    /// Sets the handler for the hover of a row.
    #[must_use]
    pub fn on_hover(mut self, f: impl Fn(Option<usize>, &mut Window, &mut App) + 'static) -> Self {
        self.on_hover = Some(Rc::new(f));
        self
    }
}

impl Legend {
    /// The element id of row `index`.
    fn id_of(&self, index: usize) -> String {
        format!("{}-row-{index}", self.id)
    }
}

impl RenderOnce for Legend {
    #[expect(clippy::too_many_lines, reason = "one build of the rows")]
    fn render(self, _window: &mut Window, cx: &mut App) -> impl IntoElement {
        let tokens: &Tokens = Tokens::for_dark(cx.theme().is_dark());
        let mono: SharedString = cx.theme().mono_font_family.clone();
        let muted: Hsla = to_hsla(tokens.muted_foreground);
        let columns: usize = columns_for(self.width);
        let items: Vec<_> = self
            .rows
            .iter()
            .enumerate()
            .map(|(index, row)| {
                let row_id: SharedString = format!("{}-row-{index}", self.id).into();
                let on_select = self.on_select.clone();
                let on_hover = self.on_hover.clone();
                let exclude: Option<ExcludeHandler> = self.exclude.clone();
                let button_id: SharedString = format!("{row_id}-button").into();
                let name_button: AnyElement = if row.activatable {
                    Button::new(button_id.clone())
                        .ghost()
                        .label(row.name.clone())
                        .on_click(move |_, window, cx| {
                            if let Some(select) = &on_select {
                                select(index, window, cx);
                            }
                        })
                        .into_any_element()
                } else {
                    h_flex()
                        .h_8()
                        .px_2p5()
                        .items_center()
                        .text_size(tokens::TEXT_BODY)
                        .text_color(to_hsla(tokens.foreground))
                        .child(row.name.clone())
                        .into_any_element()
                };
                let mut label: String = format!("{}: {}", row.name, row.size);
                if let Some(density) = &row.density {
                    label = format!("{label}, {density}");
                }
                if let Some((text, _)) = &row.delta {
                    label = format!("{label}, {text} since the earlier scan");
                }
                if let Some(reclaim) = &row.reclaim {
                    label = format!("{label}, {reclaim}");
                }
                let foreground: Hsla = to_hsla(tokens.foreground);
                let path: Option<PathBuf> = self.paths.get(index).cloned().flatten();
                let row = h_flex()
                    .id(row_id)
                    .test_support()
                    .aria_label(label)
                    .gap(tokens::SPACE_2)
                    .items_center()
                    .min_w(px(0.0))
                    // design-lint: allow(the corner of a legend row)
                    .rounded(px(6.0))
                    .when(self.highlight == Some(index), |row| {
                        row.bg(to_hsla(tokens.surface_raised))
                    })
                    .w(gpui_kit::relative(if columns == 2 { 0.5 } else { 1.0 }))
                    // Each column gives half of the SPACE_4 gutter: equal widths,
                    // and the right column ends at the content edge.
                    .pr(if columns == 2 && index % 2 == 0 {
                        tokens::SPACE_4 * 0.5
                    } else {
                        px(0.0)
                    })
                    .pl(if columns == 2 && index % 2 == 1 {
                        tokens::SPACE_4 * 0.5
                    } else {
                        px(0.0)
                    })
                    .on_hover(move |hovered, window, cx| {
                        if let Some(hover) = &on_hover {
                            hover(hovered.then_some(index), window, cx);
                        }
                    })
                    .child(
                        div()
                            // design-lint: allow(the 10 px swatch of a legend row)
                            .size(px(10.0))
                            .flex_shrink_0()
                            // design-lint: allow(the corner of a legend swatch)
                            .rounded(px(2.0))
                            .bg(row.color),
                    )
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w(px(0.0))
                            .justify_start()
                            .overflow_hidden()
                            .child(crate::ui::focus::Revealed::new(
                                button_id,
                                name_button,
                            )),
                    )
                    .children(
                        row.activatable
                            .then(|| Icon::new(IconName::ChevronRight).size_3().text_color(muted)),
                    )
                    .children(row.density.clone().map(|text| {
                        div()
                            .id(SharedString::from(format!("{}-density", self.id_of(index))))
                            .test_support()
                            .aria_label(text.clone())
                            .font_family(mono.clone())
                            .text_size(tokens::TEXT_CAPTION)
                            .text_color(muted)
                            .child(text)
                    }))
                    .children(row.reclaim.clone().map(|text| {
                        div()
                            .id(SharedString::from(format!("{}-reclaim", self.id_of(index))))
                            .test_support()
                            .aria_label(text.clone())
                            .font_family(mono.clone())
                            .text_size(tokens::TEXT_CAPTION)
                            .text_color(muted)
                            .child(text)
                    }))
                    .children(row.delta.clone().map(|(text, larger)| {
                        div()
                            .id(SharedString::from(format!("{}-delta", self.id_of(index))))
                            .test_support()
                            .aria_label(text.clone())
                            .font_family(mono.clone())
                            .text_size(tokens::TEXT_CAPTION)
                            .text_color(if larger { foreground } else { muted })
                            .child(text)
                    }))
                    .child(
                        div()
                            .font_family(mono.clone())
                            .text_size(tokens::TEXT_CAPTION)
                            .text_color(muted)
                            .child(row.size.clone()),
                    );
                match (path, &exclude) {
                    (Some(path), Some(handler)) => path_menu_with_exclude(
                        path_keys(row, fixed(path.clone())),
                        fixed(path),
                        Rc::clone(handler),
                    )
                    .into_any_element(),
                    (Some(path), None) => {
                        path_menu(path_keys(row, fixed(path.clone())), fixed(path))
                            .into_any_element()
                    }
                    (None, _) => row.into_any_element(),
                }
            })
            .collect();
        v_flex()
            .id(self.id.clone())
            .child(h_flex().flex_wrap().gap_y(tokens::SPACE_1).children(items))
    }
}
