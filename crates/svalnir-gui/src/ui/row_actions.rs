//! The row actions of a row with one path: "Show in Finder" and "Copy
//! path" (`DESIGN.md` §4, "Row menu").
//!
//! A row gets the two actions in its row menu, which a secondary click
//! opens, and through two keys that act on the row that holds the keyboard
//! focus, or on the marked row of a list that holds it. Both go through the
//! desktop port of [`crate::platform`]: the window opens no file and follows
//! no link in the path. A failure shows a toast with the reason.

use crate::{screens::controls::focus_ring, theme::tokens::Tokens};
use gpui_kit::{
    Action, App, InteractiveElement, KeyBinding, ParentElement, StatefulInteractiveElement, Styled,
    Window,
    component::{
        WindowExt as _,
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
        CopyPath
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

/// One action of the path group of a row menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowAction {
    /// Select the item in a Finder window.
    ShowInFinder,
    /// Write the path to the pasteboard as plain text.
    CopyPath,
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
        }
    }

    /// The keys of the action.
    #[must_use]
    pub const fn keys(self) -> &'static str {
        match self {
            Self::ShowInFinder => SHOW_IN_FINDER_KEYS,
            Self::CopyPath => COPY_PATH_KEYS,
        }
    }

    fn boxed(self) -> Box<dyn Action> {
        match self {
            Self::ShowInFinder => Box::new(ShowInFinder),
            Self::CopyPath => Box::new(CopyPath),
        }
    }
}

/// Registers the keys of the row actions in [`PATH_ROW_CONTEXT`].
pub fn bind_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new(SHOW_IN_FINDER_KEYS, ShowInFinder, Some(PATH_ROW_CONTEXT)),
        KeyBinding::new(COPY_PATH_KEYS, CopyPath, Some(PATH_ROW_CONTEXT)),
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
        (Ok(()), RowAction::ShowInFinder) => Ok(String::new()),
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

/// Adds the row menu with the path group to `element`. The menu reads the
/// path from `source` when it opens.
pub fn path_menu<E>(element: E, source: PathSource) -> ContextMenu<E>
where
    E: InteractiveElement + ParentElement + Styled,
{
    element.context_menu(move |menu, _, cx| path_group(menu, source(cx).as_deref()))
}

/// A row with one path: a focus stop with the focus ring of §9, the keys
/// of the two actions, and the row menu.
pub fn path_row<E>(element: E, path: PathBuf, tokens: &Tokens) -> ContextMenu<E>
where
    E: StatefulInteractiveElement + ParentElement + Styled,
{
    let source: PathSource = fixed(path);
    let element: E = path_keys(element, Rc::clone(&source))
        .focusable()
        .tab_stop(true)
        .focus_visible(move |style| style.shadow(focus_ring(tokens)));
    path_menu(element, source)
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
    }
}
