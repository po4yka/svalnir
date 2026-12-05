//! The row actions of a row with one path: "Show in Finder" and "Copy
//! path" (`DESIGN.md` §4, "Row menu").
//!
//! A row gets the two actions in its row menu, which a secondary click
//! opens, and through two keys that act on the row that holds the keyboard
//! focus, or on the marked row of a list that holds it. Both go through the
//! desktop port of [`crate::platform`]: the window opens no file and follows
//! no link in the path. A failure shows a toast with the reason.

use crate::{
    theme::tokens::{self, Tokens},
    ui::focus,
};
use gpui_kit::{
    Action, App, ElementId, FocusHandle, InteractiveElement, IntoElement, KeyBinding,
    ParentElement, RenderOnce, SharedString, StatefulInteractiveElement, Styled, Window,
    component::{
        ActiveTheme as _, WindowExt as _,
        menu::{ContextMenu, ContextMenuExt as _, PopupMenu, PopupMenuItem},
        notification::Notification,
    },
};
use std::{
    path::{Path, PathBuf},
    rc::Rc,
};

gpui_kit::actions!(
    svalnir,
    [
        /// Shows the path of the focused row in Finder (Option-Command-R).
        ShowInFinder,
        /// Copies the path of the focused row as text (Option-Command-C).
        CopyPath,
        PreviewFile
    ]
);

/// The key context of a row with one path, and of a list whose marked row
/// has one path.
pub const PATH_ROW_CONTEXT: &str = "SvalnirPathRow";

/// The keys of "Show in Finder". Command-R is Refresh, so the row action
/// adds Option.
pub const SHOW_IN_FINDER_KEYS: &str = "alt-cmd-r";

/// The keys of "Copy path", as "Copy as Pathname" in Finder.
pub const COPY_PATH_KEYS: &str = "alt-cmd-c";

pub const PREVIEW_KEYS: &str = "cmd-y";

/// One action of the path group of a row menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowAction {
    /// Select the item in a Finder window.
    ShowInFinder,
    /// Write the path to the pasteboard as plain text.
    CopyPath,
    Preview,
}

impl RowAction {
    /// The actions of the path group, in the order of the menu.
    pub const ALL: [Self; 2] = [Self::ShowInFinder, Self::CopyPath];

    /// The label of the menu entry.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::ShowInFinder => "Show in Finder",
            Self::CopyPath => "Copy path",
            Self::Preview => "Preview",
        }
    }

    /// The keys of the action.
    #[must_use]
    pub const fn keys(self) -> &'static str {
        match self {
            Self::ShowInFinder => SHOW_IN_FINDER_KEYS,
            Self::CopyPath => COPY_PATH_KEYS,
            Self::Preview => PREVIEW_KEYS,
        }
    }

    fn boxed(self) -> Box<dyn Action> {
        match self {
            Self::ShowInFinder => Box::new(ShowInFinder),
            Self::CopyPath => Box::new(CopyPath),
            Self::Preview => Box::new(PreviewFile),
        }
    }
}

/// Registers the keys of the row actions in [`PATH_ROW_CONTEXT`].
pub fn bind_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new(SHOW_IN_FINDER_KEYS, ShowInFinder, Some(PATH_ROW_CONTEXT)),
        KeyBinding::new(COPY_PATH_KEYS, CopyPath, Some(PATH_ROW_CONTEXT)),
        KeyBinding::new(PREVIEW_KEYS, PreviewFile, Some(PATH_ROW_CONTEXT)),
    ]);
}

/// Runs `action` on `path` through the desktop port.
///
/// # Errors
///
/// Returns the sentence of the toast when the port did not do the action.
pub fn run(action: RowAction, path: &Path, cx: &App) -> Result<(), String> {
    match action {
        RowAction::ShowInFinder => crate::platform::show_in_finder(path, cx)
            .map_err(|reason| format!("Finder did not show the item: {reason}.")),
        RowAction::CopyPath => {
            let Some(text) = path.to_str() else {
                return Err(format!(
                    "The path was not copied: {} is not valid UTF-8 text.",
                    path.display()
                ));
            };
            crate::platform::copy_text(text, cx)
                .map_err(|reason| format!("The path was not copied: {reason}."))
        }
        RowAction::Preview => crate::platform::preview_file(path, cx)
            .map_err(|reason| format!("Quick Look did not show the file: {reason}.")),
    }
}

/// The sentence of the toast after a path is copied.
pub const COPIED_SENTENCE: &str = "The path is on the pasteboard.";

/// The last row action of the window and its toast sentence: `Ok` with the
/// sentence of a success toast (empty: no toast), `Err` with the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastRowAction {
    /// The action.
    pub action: RowAction,
    /// The path that the action took.
    pub path: PathBuf,
    /// The sentence of the toast.
    pub toast: Result<String, String>,
}

impl gpui_kit::Global for LastRowAction {}

/// The last row action of the application, if one ran.
#[must_use]
pub fn last_row_action(cx: &App) -> Option<LastRowAction> {
    cx.try_global::<LastRowAction>().cloned()
}

/// Runs `action` on `path` and shows a toast: the reason of a failure, or
/// that the path is on the pasteboard. A shown item needs no toast: Finder
/// comes to the front.
pub fn perform(action: RowAction, path: &Path, window: &mut Window, cx: &mut App) {
    let toast: Result<String, String> = match (run(action, path, cx), action) {
        (Err(sentence), _) => Err(sentence),
        (Ok(()), RowAction::CopyPath) => Ok(COPIED_SENTENCE.to_owned()),
        (Ok(()), RowAction::ShowInFinder | RowAction::Preview) => Ok(String::new()),
    };
    match &toast {
        Err(sentence) => window.push_notification(Notification::error(sentence.clone()), cx),
        Ok(sentence) if !sentence.is_empty() => {
            window.push_notification(Notification::success(sentence.clone()), cx);
        }
        Ok(_) => {}
    }
    cx.set_global(LastRowAction {
        action,
        path: path.to_path_buf(),
        toast,
    });
}

/// The source of the path of a row at the time of an action: a fixed path,
/// or the marked row of a list. `None`: the row has no single path now.
pub type PathSource = Rc<dyn Fn(&App) -> Option<PathBuf>>;

/// A source that always gives `path`.
#[must_use]
pub fn fixed(path: PathBuf) -> PathSource {
    Rc::new(move |_| Some(path.clone()))
}

/// Adds the path group to `menu`: "Show in Finder" and "Copy path", each
/// with its key hint. With no path, both entries are disabled. Another
/// group of the row menu, for example "Exclude", follows after a separator.
#[must_use]
pub fn path_group(mut menu: PopupMenu, path: Option<&Path>) -> PopupMenu {
    for action in RowAction::ALL {
        let mut item: PopupMenuItem = PopupMenuItem::new(action.label())
            .action(action.boxed())
            .disabled(path.is_none());
        if let Some(path) = path.map(Path::to_path_buf) {
            item = item.on_click(move |_, window, cx| perform(action, &path, window, cx));
        }
        menu = menu.item(item);
    }
    menu
}

/// The handler of the "Exclude" entry of a row menu: it adds the path to
/// the exclusions of the configuration (`DESIGN.md` §4, "Row menu").
pub type ExcludeHandler = Rc<dyn Fn(&Path, &mut Window, &mut App)>;

/// The label of the entry that adds the path of a row to the exclusions.
pub const EXCLUDE_LABEL: &str = "Exclude";

/// Whether the configuration can name `path` exactly: an absolute path of
/// valid UTF-8 text. Another path has a disabled "Exclude" entry.
#[must_use]
pub fn excludable(path: &Path) -> bool {
    path.is_absolute() && path.to_str().is_some()
}

/// Adds the exclusion group to `menu` after a separator: "Exclude", which
/// runs `handler` on the path. With no path, or with a path that the
/// configuration cannot name exactly ([`excludable`]), the entry is
/// disabled.
#[must_use]
pub fn exclude_group(menu: PopupMenu, path: Option<&Path>, handler: &ExcludeHandler) -> PopupMenu {
    let path: Option<PathBuf> = path.filter(|path| excludable(path)).map(Path::to_path_buf);
    let mut item: PopupMenuItem = PopupMenuItem::new(EXCLUDE_LABEL).disabled(path.is_none());
    if let Some(path) = path {
        let handler: ExcludeHandler = Rc::clone(handler);
        item = item.on_click(move |_, window, cx| handler(&path, window, cx));
    }
    menu.separator().item(item)
}

/// Adds the row menu with the path group and the exclusion group to
/// `element`. The menu reads the path from `source` when it opens.
pub fn path_menu_with_exclude<E>(
    element: E,
    source: PathSource,
    handler: ExcludeHandler,
) -> ContextMenu<E>
where
    E: InteractiveElement + ParentElement + Styled,
{
    element.context_menu(move |menu, _, cx| {
        let path: Option<PathBuf> = source(cx);
        exclude_group(path_group(menu, path.as_deref()), path.as_deref(), &handler)
    })
}

/// Adds the key context and the handlers of the two actions to `element`.
/// When `source` gives no path, the action goes on to the next handler
/// above the element.
pub fn path_keys<E: InteractiveElement>(element: E, source: PathSource) -> E {
    let copy: PathSource = Rc::clone(&source);
    element
        .key_context(PATH_ROW_CONTEXT)
        .on_action(move |_: &ShowInFinder, window, cx| match source(cx) {
            Some(path) => perform(RowAction::ShowInFinder, &path, window, cx),
            None => cx.propagate(),
        })
        .on_action(move |_: &CopyPath, window, cx| match copy(cx) {
            Some(path) => perform(RowAction::CopyPath, &path, window, cx),
            None => cx.propagate(),
        })
}

pub fn preview_group(menu: PopupMenu, path: &Path) -> PopupMenu {
    let path: PathBuf = path.to_path_buf();
    let action: RowAction = RowAction::Preview;
    menu.separator().item(
        PopupMenuItem::new(action.label())
            .action(action.boxed())
            .on_click(move |_, window, cx| perform(action, &path, window, cx)),
    )
}

pub fn preview_keys<E: InteractiveElement>(element: E, source: PathSource) -> E {
    element.on_action(move |_: &PreviewFile, window, cx| match source(cx) {
        Some(path) => perform(RowAction::Preview, &path, window, cx),
        None => cx.propagate(),
    })
}

pub fn listed_menu<E>(element: E, path: PathBuf, file: bool) -> ContextMenu<E>
where
    E: InteractiveElement + ParentElement + Styled,
{
    element.context_menu(move |menu, _, _| {
        let menu: PopupMenu = path_group(menu, Some(&path));
        if file {
            preview_group(menu, &path)
        } else {
            menu
        }
    })
}

/// Adds the row menu with the path group to `element`. The menu reads the
/// path from `source` when it opens.
pub fn path_menu<E>(element: E, source: PathSource) -> ContextMenu<E>
where
    E: InteractiveElement + ParentElement + Styled,
{
    element.context_menu(move |menu, _, cx| path_group(menu, source(cx).as_deref()))
}

/// A row with one path: a focus stop with the focus ring of §9, the keys
/// of the two actions, and the row menu. The stop has its own focus handle,
/// kept under `key`, so that the test support of `gpui-kit` observes its
/// focus and the window reveals it ([`crate::ui::focus`]).
pub fn path_row<E>(key: impl Into<SharedString>, element: E, path: PathBuf) -> PathRow<E>
where
    E: StatefulInteractiveElement + ParentElement + Styled + IntoElement + 'static,
{
    // The handle follows the path, not the place of the row, so the focus
    // stays on the same item after a new scan or a new sort.
    let key: SharedString = SharedString::from(format!("{}:{}", key.into(), path.display()));
    PathRow { key, element, path }
}

/// The element of [`path_row`].
#[derive(IntoElement)]
pub struct PathRow<E: StatefulInteractiveElement + ParentElement + Styled + IntoElement + 'static> {
    key: SharedString,
    element: E,
    path: PathBuf,
}

impl<E: StatefulInteractiveElement + ParentElement + Styled + IntoElement + 'static> std::fmt::Debug
    for PathRow<E>
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PathRow")
            .field("key", &self.key)
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl<E> RenderOnce for PathRow<E>
where
    E: StatefulInteractiveElement + ParentElement + Styled + IntoElement + 'static,
{
    fn render(self, window: &mut Window, cx: &mut App) -> impl IntoElement {
        let tokens: &Tokens = Tokens::for_dark(cx.theme().is_dark());
        let handle: FocusHandle = window
            .use_keyed_state(
                ElementId::from(SharedString::from(format!("{}-focus", self.key))),
                cx,
                |_, cx| cx.focus_handle().tab_stop(true),
            )
            .read(cx)
            .clone();
        let source: PathSource = fixed(self.path);
        let element: E = path_keys(self.element, Rc::clone(&source))
            .track_focus(&handle)
            .relative()
            .child(focus::probe(&handle))
            .children(focus::focus_frame(
                &handle,
                window,
                tokens,
                Some(tokens::CELL_RADIUS),
            ));
        path_menu(element, source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_keys_do_not_take_a_key_of_the_window() {
        // The window binds Command-1 to Command-7, Command-R, Command-W,
        // Control-Command-S, Command-], and Command-[.
        for action in RowAction::ALL {
            assert!(action.keys().starts_with("alt-cmd-"), "{}", action.keys());
        }
        assert_ne!(SHOW_IN_FINDER_KEYS, COPY_PATH_KEYS);
        assert_eq!(RowAction::Preview.keys(), "cmd-y");
    }

    #[test]
    fn only_an_absolute_path_of_text_can_be_excluded() {
        use std::os::unix::ffi::OsStrExt as _;
        assert!(excludable(Path::new("/Users/u/Developer/big")));
        assert!(!excludable(Path::new("Developer/big")));
        assert!(!excludable(Path::new(std::ffi::OsStr::from_bytes(
            b"/Users/u/\xff"
        ))));
    }

    #[test]
    fn the_menu_labels_are_in_sentence_case() {
        assert_eq!(RowAction::ShowInFinder.label(), "Show in Finder");
        assert_eq!(RowAction::CopyPath.label(), "Copy path");
        assert_eq!(RowAction::Preview.label(), "Preview");
    }
}
