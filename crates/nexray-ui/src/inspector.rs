use super::workspace::{InspectorScroll, MONO, selection_color};
use super::{CaptureSessionViewState, NexrayRoot, SessionAnalysis};
use gpui::IntoElement;
use gpui::prelude::FluentBuilder as _;
use gpui::{
    AnyElement, ClipboardItem, InteractiveElement as _, KeyDownEvent, ParentElement as _,
    StatefulInteractiveElement as _, Styled as _, WeakEntity, div, px,
};
use guic::core::{AccessibilityElementExt as _, AccessibilityProps, Role};
use guic::prelude::{
    Button, ComponentSize, Icon, IconName, Label, Separator, Theme, TreeNavigation,
    TreeNavigationOutcome, TreeNode, TreeView, VirtualList,
};
use nexray_analysis::store::PacketStore;
use nexray_core::{ByteRange, PacketDetailNode};
use nexray_packet::decode_details;
use std::collections::BTreeSet;
use std::sync::Arc;

pub(super) fn detail_tree_node(
    node: &PacketDetailNode,
    view: &CaptureSessionViewState,
    expanded_types: &BTreeSet<String>,
) -> TreeNode {
    let mut tree = TreeNode::new(node.id.0.to_string(), node.label.to_string())
        .expanded(
            view.expanded_detail_nodes.contains(&node.id.0)
                || expanded_types.contains(node.label.as_ref()),
        )
        .selected(view.selected_detail_node == Some(node.id.0))
        .children(
            node.children
                .iter()
                .map(|child| detail_tree_node(child, view, expanded_types))
                .collect(),
        );
    if let Some(value) = &node.value {
        tree = tree.detail(value.to_string());
    }
    tree
}

fn compact_detail_rows(
    node: &PacketDetailNode,
    depth: usize,
    view: &CaptureSessionViewState,
    expanded_types: &BTreeSet<String>,
    root: &WeakEntity<NexrayRoot>,
    focus: &gpui::FocusHandle,
    theme: &Theme,
) -> Vec<AnyElement> {
    let mut rows = Vec::new();
    let id = node.id.0;
    let expanded =
        view.expanded_detail_nodes.contains(&id) || expanded_types.contains(node.label.as_ref());
    let branch = !node.children.is_empty();
    let selected = view.selected_detail_node == Some(id);
    let select_root = root.clone();
    let select_focus = focus.clone();
    let toggle_root = root.clone();
    let toggle_focus = focus.clone();
    let mut accessibility = AccessibilityProps::new(Role::TreeItem)
        .label(node.value.as_ref().map_or_else(
            || node.label.to_string(),
            |value| format!("{} {}", node.label, value),
        ))
        .selected(selected);
    if branch {
        accessibility = accessibility.expanded(expanded);
    }
    rows.push(
        div()
            .id(("packet-detail-row", id))
            .accessibility(accessibility)
            .h(px(24.0))
            .w_full()
            .pl(px(4.0 + depth as f32 * 14.0))
            .pr_1()
            .flex()
            .items_center()
            .gap_1()
            .overflow_hidden()
            .whitespace_nowrap()
            .cursor_pointer()
            .when(selected, |row| {
                row.bg(selection_color()).text_color(gpui::rgb(0xffffff))
            })
            .when(!selected, |row| {
                row.when(depth == 0, |row| row.bg(theme.muted().opacity(0.62)))
                    .hover(|style| style.bg(theme.primary().opacity(0.14)))
            })
            .on_click(move |_, window, cx| {
                select_focus.focus(window, cx);
                let _ = select_root.update(cx, |this, cx| {
                    this.select_detail_node(id);
                    cx.notify();
                });
            })
            .child(
                div()
                    .id(("packet-detail-toggle", id))
                    .w(px(16.0))
                    .h(px(24.0))
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .when(branch, |marker| {
                        marker.child(
                            Icon::new(if expanded {
                                IconName::ChevronDown
                            } else {
                                IconName::ChevronRight
                            })
                            .size(12.0)
                            .color(if selected {
                                gpui::rgb(0xffffff).into()
                            } else {
                                theme.muted_foreground()
                            }),
                        )
                    })
                    .when(branch, |marker| {
                        marker.cursor_pointer().on_click(move |_, window, cx| {
                            cx.stop_propagation();
                            toggle_focus.focus(window, cx);
                            let _ = toggle_root.update(cx, |this, cx| {
                                this.toggle_detail_node(id);
                                this.select_detail_node(id);
                                cx.notify();
                            });
                        })
                    }),
            )
            .child(
                div()
                    .flex_shrink_0()
                    .when(depth == 0, |label| {
                        label.font_weight(gpui::FontWeight::SEMIBOLD)
                    })
                    .child(node.label.to_string()),
            )
            .when_some(node.value.as_ref(), |row, value| {
                row.child(
                    div()
                        .min_w_0()
                        .text_ellipsis()
                        .overflow_hidden()
                        .when(!selected, |v| v.text_color(theme.muted_foreground()))
                        .child(value.to_string()),
                )
            })
            .into_any_element(),
    );
    if expanded {
        for child in node.children.iter() {
            rows.extend(compact_detail_rows(
                child,
                depth + 1,
                view,
                expanded_types,
                root,
                focus,
                theme,
            ));
        }
    }
    rows
}

pub(super) fn packet_inspector(
    store: &PacketStore,
    analysis: &SessionAnalysis,
    root: WeakEntity<NexrayRoot>,
    theme: Theme,
    inspector: &InspectorScroll,
    height: f32,
    detail_focus: gpui::FocusHandle,
) -> AnyElement {
    let view = &analysis.view;
    let Some(packet) = view.selected_packet.and_then(|id| store.get(id)) else {
        return div()
            .h(px(height))
            .w_full()
            .rounded(px(theme.radius.lg))
            .border_1()
            .border_color(theme.border())
            .flex()
            .items_center()
            .justify_center()
            .child(Label::new("Select a packet to inspect").muted(true))
            .into_any_element();
    };
    let details = analysis
        .detail_cache
        .as_ref()
        .filter(|(id, _)| *id == packet.id)
        .map(|(_, nodes)| Arc::clone(nodes))
        .unwrap_or_else(|| decode_details(&packet));
    let nodes = details
        .iter()
        .map(|node| detail_tree_node(node, view, &analysis.expanded_detail_types))
        .collect();
    let navigation = TreeView::new("packet-details-navigation").nodes(nodes);
    let current = navigation
        .selected_node_id()
        .or_else(|| navigation.visible_node_ids().first().cloned());
    let keyboard_root = root.clone();
    let mut rows = Vec::new();
    for node in details.iter() {
        rows.extend(compact_detail_rows(
            node,
            0,
            view,
            &analysis.expanded_detail_types,
            &root,
            &detail_focus,
            &theme,
        ));
    }
    let detail_scroll = inspector.details.clone();
    let tree = div()
        .id("packet-details")
        .debug_selector(|| "packet-details".to_owned())
        .track_scroll(&inspector.details)
        .accessibility(AccessibilityProps::new(Role::Tree).label("Packet Details"))
        .track_focus(&detail_focus)
        .key_context("GuicTreeView")
        .on_key_down(move |event: &KeyDownEvent, _, cx| {
            let Some(current) = &current else {
                return;
            };
            let direction = match event.keystroke.key.as_str() {
                "up" => Some(TreeNavigation::Up),
                "down" => Some(TreeNavigation::Down),
                "left" => Some(TreeNavigation::Left),
                "right" => Some(TreeNavigation::Right),
                "home" => Some(TreeNavigation::Home),
                "end" => Some(TreeNavigation::End),
                "space" => None,
                _ => return,
            };
            let outcome = direction.map_or_else(
                || TreeNavigationOutcome::Select(current.clone()),
                |direction| navigation.navigation_outcome(current, direction),
            );
            let _ = keyboard_root.update(cx, |this, cx| {
                match outcome {
                    TreeNavigationOutcome::Select(id) => {
                        if let Some(index) = navigation
                            .visible_node_ids()
                            .iter()
                            .position(|node| node == &id)
                        {
                            detail_scroll.scroll_to_item(index);
                        }
                        if let Ok(id) = id.parse() {
                            this.select_detail_node(id);
                        }
                    }
                    TreeNavigationOutcome::Toggle(id) => {
                        if let Ok(id) = id.parse() {
                            this.toggle_detail_node(id);
                            this.select_detail_node(id);
                        }
                    }
                    TreeNavigationOutcome::Noop => {}
                }
                cx.notify();
            });
            cx.stop_propagation();
        })
        .h(px((height - 32.0).max(0.0)))
        .overflow_y_scroll()
        .children(rows);
    let bytes_per_row = inspector.columns;
    let packet_bytes = packet.bytes.clone();
    let highlighted = view.highlighted_bytes.clone();
    let rendered_highlight = highlighted.clone();
    let hex_theme = theme.clone();
    let hex_count = packet_bytes.len().div_ceil(bytes_per_row);
    let rendered_bytes = packet_bytes.clone();
    let hex = VirtualList::new("packet-hex", hex_count, move |range, _, _| {
        range
            .map(|index| {
                hex_inspector_row(
                    &rendered_bytes,
                    index,
                    bytes_per_row,
                    rendered_highlight.as_ref(),
                    &hex_theme,
                    &root,
                )
            })
            .collect()
    })
    .height(px((height - 32.0).max(0.0)))
    .item_height(px(21.0))
    .track_scroll(inspector.hex.clone());
    // Clipboard text is only needed on demand. In particular, never allocate
    // one String per captured byte while rendering a virtualized inspector.
    let hex_bytes = packet_bytes.clone();
    let ascii_bytes = packet_bytes.clone();
    let selected_bytes = highlighted.as_ref().and_then(|range| {
        let end = range.end()?;
        packet_bytes.get(range.offset..end)?;
        Some(packet_bytes.slice(range.offset..end))
    });
    div()
        .h(px(height))
        .w_full()
        .flex()
        .gap_2()
        .child(
            div()
                .min_w_0()
                .flex_1()
                .h(px(height))
                .rounded(px(theme.radius.lg))
                .border_1()
                .border_color(theme.border())
                .overflow_hidden()
                .child(
                    div()
                        .h(px(29.0))
                        .bg(theme.muted())
                        .px_2()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(format!("Packet details   #{}", packet.id))
                        .when_some(highlighted.as_ref(), |bar, range| {
                            bar.child(div().text_color(theme.muted_foreground()).child(format!(
                                "Offset 0x{:04x}   ·   {} B",
                                range.offset, range.length
                            )))
                        }),
                )
                .child(Separator::new())
                .child(tree),
        )
        .child(
            div()
                .min_w_0()
                .flex_1()
                .h(px(height))
                .rounded(px(theme.radius.lg))
                .border_1()
                .border_color(theme.border())
                .overflow_hidden()
                .child(
                    div()
                        .h(px(29.0))
                        .bg(theme.muted())
                        .px_2()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(format!("Packet bytes   {} B", packet_bytes.len()))
                        .child(
                            div()
                                .flex()
                                .gap_1()
                                .child(
                                    Button::new("Copy Hex")
                                        .size(ComponentSize::Small)
                                        .ghost()
                                        .on_click(move |_, _, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                clipboard_hex(&hex_bytes),
                                            ));
                                        }),
                                )
                                .child(
                                    Button::new("Copy ASCII")
                                        .size(ComponentSize::Small)
                                        .ghost()
                                        .on_click(move |_, _, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                clipboard_ascii(&ascii_bytes),
                                            ));
                                        }),
                                )
                                .when_some(selected_bytes, |actions, selected_bytes| {
                                    actions.child(
                                        Button::new("Copy Field")
                                            .size(ComponentSize::Small)
                                            .ghost()
                                            .on_click(move |_, _, cx| {
                                                cx.write_to_clipboard(ClipboardItem::new_string(
                                                    clipboard_hex(&selected_bytes),
                                                ));
                                            }),
                                    )
                                }),
                        ),
                )
                .child(Separator::new())
                .child(hex),
        )
        .into_any_element()
}

pub(super) fn clipboard_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len().saturating_mul(3).saturating_sub(1));
    for (index, byte) in bytes.iter().enumerate() {
        if index != 0 {
            output.push(' ');
        }
        output.push(char::from(DIGITS[usize::from(byte >> 4)]));
        output.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    output
}

pub(super) fn clipboard_ascii(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| {
            if byte.is_ascii_graphic() || *byte == b' ' {
                char::from(*byte)
            } else {
                '.'
            }
        })
        .collect()
}

fn hex_inspector_row(
    bytes: &[u8],
    row: usize,
    bytes_per_row: usize,
    highlighted: Option<&ByteRange>,
    theme: &Theme,
    root: &WeakEntity<NexrayRoot>,
) -> AnyElement {
    let start = row.saturating_mul(bytes_per_row);
    let selected_end = highlighted.and_then(ByteRange::end);
    let byte_is_selected = |index: usize| {
        highlighted.is_some_and(|range| {
            selected_end.is_some_and(|selected_end| index >= range.offset && index < selected_end)
        })
    };
    let mut hex = div().flex().flex_shrink_0().items_center().ml_2();
    let mut ascii = div().flex().flex_shrink_0().items_center().ml_2();
    for index in start..start.saturating_add(bytes_per_row) {
        let selected = byte_is_selected(index);
        let background = if selected {
            selection_color()
        } else {
            theme.background()
        };
        let hex_value = bytes
            .get(index)
            .map_or_else(|| "  ".to_owned(), |byte| format!("{byte:02x}"));
        let ascii_value = bytes.get(index).map_or(' ', |byte| {
            if byte.is_ascii_graphic() || *byte == b' ' {
                char::from(*byte)
            } else {
                '.'
            }
        });
        let cell = |kind: &'static str, width, value: String| {
            let root = root.clone();
            let hover = theme.primary().opacity(0.23);
            div()
                .id((kind, index))
                .w(px(width))
                .flex_shrink_0()
                .bg(background)
                .text_center()
                .when(selected, |cell| cell.text_color(gpui::rgb(0xffffff)))
                .when(index < bytes.len(), |cell| {
                    cell.cursor_pointer()
                        .when(!selected, |cell| cell.hover(move |style| style.bg(hover)))
                        .on_click(move |_, window, cx| {
                            let _ = root.update(cx, |this, cx| {
                                this.inspect_byte(index);
                                this.control_focus["details"].focus(window, cx);
                                cx.notify();
                            });
                        })
                })
                .child(value)
        };
        hex = hex.child(
            cell("hex-byte", 22.0, hex_value)
                .when(index > start && (index - start).is_multiple_of(8), |cell| {
                    cell.ml(px(8.0))
                }),
        );
        ascii = ascii.child(cell("ascii-byte", 8.0, ascii_value.to_string()));
    }
    div()
        .h(px(21.0))
        .w_full()
        .font_family(MONO)
        .text_size(px(12.5))
        .px_2()
        .flex()
        .items_center()
        .whitespace_nowrap()
        .child(
            div()
                .w(px(60.0))
                .text_color(theme.muted_foreground())
                .flex_shrink_0()
                .child(format!("{start:08x}")),
        )
        .child(hex)
        .child(ascii)
        .into_any_element()
}

pub fn hex_rows(bytes: &[u8], bytes_per_row: usize) -> Vec<String> {
    if bytes_per_row == 0 {
        return Vec::new();
    }
    bytes
        .chunks(bytes_per_row)
        .enumerate()
        .map(|(index, chunk)| {
            let hex = chunk
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<Vec<_>>()
                .join(" ");
            let ascii = chunk
                .iter()
                .map(|byte| {
                    if byte.is_ascii_graphic() || *byte == b' ' {
                        char::from(*byte)
                    } else {
                        '.'
                    }
                })
                .collect::<String>();
            format!(
                "{:08x}  {:width$}  {ascii}",
                index * bytes_per_row,
                hex,
                width = bytes_per_row * 3 - 1
            )
        })
        .collect()
}
