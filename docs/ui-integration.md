# GUIC integration boundaries

Nexray uses GUIC 0.7.0 components directly where they cover the required behavior.
Prefer configuring a component or adding application key bindings to copying its
implementation. Recheck the remaining adapters when upgrading GUIC.

## Standard components

- Display filters and packet-summary search use `guic::prelude::TextInput`.
  GUIC owns caret blinking, horizontal scrolling, native text ranges, IME,
  clipboard ordering, accessibility editing, and undo/redo. Nexray only adds
  macOS Command-Left/Right bindings and application submit/clear commands.
  Those commands defer to active composition. Programmatic resets use
  `set_value` on the retained entity, preserving focus and clearing edit history.
- Conversation and endpoint pagination uses `Paginator`, including direct page
  selection. Nexray supplies the page size, item count, and visible-row summary.
- Statistics charts use GUIC's built-in domain labels. Line charts position
  elapsed-time labels at their numeric coordinates. Bar charts center category
  labels on the bars. GUIC skips labels that would overlap.
- Controls, menus, selectors, trees, and virtual lists use
  GUIC components or their navigation models. Session state, packet retention,
  filtering, selection, and packet-byte highlighting remain application-owned.

## Adapters still needed in 0.7.0

- `CompactTable` preserves 24-pixel rows and a 30-pixel header. GUIC's
  `DataTable::row_height` does not remove the fixed vertical cell padding;
  substituting it changes density or clips content. The packet table also needs
  retained packet IDs, live follow behavior, and semantic packet colors.
- Desktop menu surfaces use GUIC `Menu`. The surrounding application menu bar
  supplies focus restoration, top-level keyboard navigation, disabled commands,
  and Windows caption integration that `Menubar` does not expose together.
- Title bars retain OS-specific hit testing, compositor decoration negotiation,
  and the application's unsaved-capture close guard.
- File dialogs use GPUI platform prompts. The Linux fallback handles portal
  denial for capability-bearing capture processes; a generic file-picker
  component does not replace this platform requirement.

Regression tests in `crates/nexray-ui/src/review_tests.rs` exercise the actual
filter/search bars, clipboard and history shortcuts, native composition,
programmatic resets, and paginator callbacks through GPUI test windows.
