# 0006. Quick Look panel with no responder-chain controller

Status: Accepted (2026-12-05)

Code: `crates/svalnir-gui/src/platform.rs` (`PreviewPort`, `SystemPreview`, `preview_check`), `crates/svalnir-gui/src/platform/quick_look.rs` (`show`, `PreviewSource`), `crates/svalnir-gui/src/ui/row_actions.rs` (`RowAction::Preview`, `PREVIEW_KEYS`)

## Context

`DESIGN.md` §4 ("Row menu") gives a row of one file the action "Preview", which shows the file in the Quick Look panel of the system (backlog task `STOR-12`). AppKit expects an object in the responder chain of the key window to take control of the shared `QLPreviewPanel` (`acceptsPreviewPanelControl:`) and to set the data source of the panel. The responder chain of a GPUI window is the `NSWindow` and `NSView` classes of GPUI, which the client does not own. Space already has a meaning in the two lists that have file rows.

## Decision

- The client does not take part in the responder chain. On the main thread, `show` orders the shared panel to the front, then sets the data source of the panel and reloads it. AppKit can log that the panel has no controller; the panel shows the item.
- The data source is one object with one file URL (`NSURL` is a `QLPreviewItem`). The panel keeps a weak reference to it, so a thread-local slot keeps the newest data source alive until the next preview replaces it.
- Before the panel opens, `preview_check` reads the metadata of the path with `lstat`: the conditions of `reveal_check`, and the item is a regular file. A link is refused, because Quick Look would follow it. The client does not read or decode the file, and keeps no thumbnail.
- The key of the action is Command-Y, the Quick Look key of Finder, and not Space.
- The port (`PreviewPort`) is a global of the application, apart from the desktop port, so a test gives a port that records the path and no test opens the panel.

## Consequences

- If a later AppKit release refuses a data source with no controller, the client must give a responder that GPUI puts in the chain, or a panel of its own; the port and the row actions do not change.
- The panel shows the file that is at the path when Quick Look reads it. The check before the panel is not atomic with that read; the read opens the file only to show it and changes nothing.
