//! Shared layout for live and file-backed packet analysis.

use super::*;

pub(super) const MONO: &str = if cfg!(target_os = "macos") {
    "Menlo"
} else if cfg!(target_os = "windows") {
    "Consolas"
} else {
    "DejaVu Sans Mono"
};

pub(super) fn selection_color() -> gpui::Hsla {
    gpui::rgb(0x2455a2).into()
}

#[derive(Default)]
pub(super) struct InspectorScroll {
    pub(super) details: gpui::ScrollHandle,
    pub(super) hex: UniformListScrollHandle,
    pub(super) columns: usize,
}

impl InspectorScroll {
    pub(super) fn reset(&self) {
        self.details.scroll_to_item(0);
        self.hex.scroll_to_item(0, ScrollStrategy::Nearest);
    }

    pub(super) fn reveal(&self, range: Option<&ByteRange>) {
        if let Some(range) = range {
            self.hex
                .scroll_to_item(range.offset / self.columns.max(1), ScrollStrategy::Center);
        }
    }
}

// Account for the pane gap, borders, padding, offset, ASCII gutter and octet groups.
pub(super) fn fitted_bytes_per_row(width: f32, preferred: usize) -> usize {
    let available = (width - 8.0) / 2.0 - 2.0;
    let fits =
        |count: usize| 100.0 + count as f32 * 30.0 + ((count - 1) / 8) as f32 * 8.0 <= available;
    let preferred = preferred.clamp(8, 32);
    if fits(preferred) {
        preferred
    } else if preferred > 16 && fits(16) {
        16
    } else {
        8
    }
}

pub(super) fn fitted_columns(
    mut columns: PacketColumnSettings,
    mode: TimeDisplayMode,
    width: f32,
) -> PacketColumnSettings {
    if columns == PacketColumnSettings::default() {
        columns.number = 70;
        columns.time = 116;
        columns.length = 74;
        columns.protocol = 92;
        let endpoint = ((width - 560.0) / 2.0).clamp(140.0, 220.0) as u16;
        columns.source = endpoint;
        columns.destination = endpoint;
    }
    columns_for_time(columns, mode)
}

impl NexrayRoot {
    pub(super) fn jump_to_latest(&mut self, cx: &mut Context<Self>) {
        if let Some(session) = &mut self.live_session {
            session.view.follow_mode = FollowMode::FollowingTail;
        }
        self.packet_scroll.scroll_to_bottom();
        cx.notify();
    }

    pub(super) fn session_toolbar(
        &self,
        view: &CaptureSessionViewState,
        source: &SessionSource,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let busy = self.save_operation.is_some() || self.load_operation.is_some();
        let live = self.live_session.is_some();
        let theme = Theme::global(cx).clone();
        div()
            .w_full()
            .flex_shrink_0()
            .flex()
            .items_center()
            .gap_2()
            .child(self.interfaces_button(cx))
            .child(
                div()
                    .min_w_0()
                    .flex_1()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .child(source.label()),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_1()
                    .flex_shrink_0()
                    .child(
                        Button::new(if live { "Save…" } else { "Save as…" })
                            .size(ComponentSize::Small)
                            .secondary()
                            .disabled(busy)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if live {
                                    this.save_capture(ExportScope::EntireSession, cx);
                                } else {
                                    this.save_capture_as(ExportScope::EntireSession, true, cx);
                                }
                            })),
                    )
                    .child(
                        div()
                            .ml_2()
                            .text_color(theme.muted_foreground())
                            .child("Export"),
                    )
                    .child(
                        Button::new("Displayed…")
                            .accessible_label("Export displayed packets")
                            .size(ComponentSize::Small)
                            .ghost()
                            .disabled(busy || view.visible_packet_ids.read().is_empty())
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.save_capture(ExportScope::DisplayedPackets, cx)
                            })),
                    )
                    .child(
                        Button::new("Selected…")
                            .accessible_label("Export selected packets")
                            .size(ComponentSize::Small)
                            .ghost()
                            .disabled(busy || view.selected_packets.is_empty())
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.save_capture(ExportScope::SelectedPackets, cx)
                            })),
                    ),
            )
            .child(div().h(px(18.0)).w(px(1.0)).bg(theme.border()))
            .child(analysis_tabs(view.active_analysis_tab, cx.weak_entity()).flex_shrink_0())
    }

    pub(super) fn session_counts(&self) -> Option<String> {
        if self.interface_selection_open || self.utility_view.is_some() {
            return None;
        }
        let (view, store, flows) = if let Some(session) = &self.live_session {
            (&session.view, &session.store, session.flows.lock().len())
        } else {
            let session = self.session.as_ref()?;
            (&session.view, &session.store, session.flows.len())
        };
        let metadata = store.metadata();
        Some(format!(
            "{} / {} displayed    ·    {} selected    ·    {} B    ·    {} conversations",
            view.visible_packet_ids.read().len(),
            metadata.retained_packets,
            view.selected_packets.len(),
            metadata.retained_bytes,
            flows
        ))
    }

    pub(super) fn live_status(
        &self,
        session: &LiveSessionModel,
        theme: &Theme,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let counters = session.counters();
        let (pps, bps) = session.average_rates();
        let warning = session.recovery_warning.lock().is_some();
        let dropped = counters.packets_dropped_queue > 0
            || counters.packets_dropped_retention > 0
            || counters.kernel_dropped.is_some_and(|n| n > 0)
            || counters.parse_failures > 0;
        let running = session.is_running();
        let readout = div().min_w_0().flex_1().text_size(px(theme.typography.text_sm)).line_height(px(20.0))
            .child(format!("{:?}  ·  {}  ·  {} received  ·  {} B  ·  {pps} pkt/s  ·  {bps} B/s{}",
                session.state(), if session.is_dirty() {"Unsaved"} else {"Saved"},
                counters.packets_received, counters.bytes_received,
                if warning {"  ·  Recovery unavailable (see Diagnostics)"} else {""}))
            .child(div().text_color(if dropped { theme.danger() } else { theme.muted_foreground() })
                .child(format!("Queue drops {}  ·  Retention drops {}  ·  Kernel drops {}  ·  Parse failures {}",
                    counters.packets_dropped_queue, counters.packets_dropped_retention,
                    counters.kernel_dropped.map_or_else(|| "unavailable".to_owned(), |n| n.to_string()), counters.parse_failures)));
        div()
            .h(px(40.0))
            .flex_shrink_0()
            .flex()
            .gap_2()
            .items_center()
            .child(
                Button::new(if running {
                    "Stop capture"
                } else {
                    "New capture"
                })
                .size(ComponentSize::Small)
                .when(running, Button::danger)
                .disabled(!running && !self.capture_capabilities.live_capture)
                .on_click(
                    cx.listener(|this, _, window, cx| this.request_toggle_capture(window, cx)),
                ),
            )
            .child(readout)
            .when(
                session.view.follow_mode != FollowMode::FollowingTail,
                |bar| {
                    bar.child(
                        Button::new("Jump to latest")
                            .size(ComponentSize::Small)
                            .on_click(cx.listener(|this, _, _, cx| this.jump_to_latest(cx))),
                    )
                },
            )
    }

    pub(super) fn interface_summary(&self, theme: &Theme) -> gpui::Div {
        let adapter = self.selected_adapter();
        let reason = if !self.capture_capabilities.live_capture {
            Some("Live capture is unavailable. Open a saved capture to inspect packets.")
        } else if let Some(adapter) = adapter {
            adapter.capture_unavailable_reason
        } else {
            Some("Select an interface to start a capture.")
        };
        div()
            .flex()
            .items_center()
            .gap_2()
            .text_color(theme.muted_foreground())
            .when_some(adapter, |row, adapter| {
                row.child(
                    div()
                        .text_color(theme.foreground())
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .child(
                            adapter
                                .friendly_name
                                .as_deref()
                                .unwrap_or(&adapter.name)
                                .to_owned(),
                        ),
                )
            })
            .when_some(reason, |row, message| row.child(message))
            .when(reason.is_none(), |row| {
                let Some(adapter) = adapter else {
                    return row;
                };
                let mut details = vec![adapter.interface_type.to_string()];
                details.extend(adapter.addresses.iter().map(ToString::to_string));
                row.child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .whitespace_nowrap()
                        .text_ellipsis()
                        .overflow_hidden()
                        .child(details.join("   ·   ")),
                )
            })
    }

    pub(super) fn recent_captures(&self, busy: bool, cx: &mut Context<Self>) -> gpui::Div {
        let theme = Theme::global(cx);
        div()
            .flex_shrink_0()
            .flex()
            .flex_col()
            .gap_1()
            .pt_2()
            .border_t_1()
            .border_color(theme.border())
            .child(
                div()
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .child("Recent captures"),
            )
            .children(
                self.settings_file
                    .settings
                    .recent_files
                    .iter()
                    .take(4)
                    .enumerate()
                    .map(|(index, path)| {
                        let path = path.clone();
                        let label = path
                            .file_name()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .into_owned();
                        let parent = path.parent().unwrap_or(Path::new("")).display().to_string();
                        let description = path.display().to_string();
                        let label = if label.chars().count() > 44 {
                            format!(
                                "{}…{}",
                                label.chars().take(29).collect::<String>(),
                                label
                                    .chars()
                                    .skip(label.chars().count() - 12)
                                    .collect::<String>()
                            )
                        } else {
                            label
                        };
                        let id = format!("recent-capture-{index}");
                        let open = cx.listener(move |this, _: &gpui::ClickEvent, window, cx| {
                            this.request_open_capture_path(path.clone(), window, cx);
                        });
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                Button::new(label)
                                    .id(id)
                                    .ghost()
                                    .size(ComponentSize::Small)
                                    .disabled(busy)
                                    .accessible_label(description.clone())
                                    .on_click(open)
                                    .tooltip(description),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .text_color(theme.muted_foreground())
                                    .child(parent),
                            )
                    }),
            )
    }

    pub(super) fn reveal_filtered_selection(&self) {
        let view = if let Some(session) = &self.live_session {
            if session.view.follow_mode == FollowMode::FollowingTail {
                self.packet_scroll.scroll_to_bottom();
                return;
            }
            &session.view
        } else if let Some(session) = &self.session {
            &session.view
        } else {
            return;
        };
        let ids = view.visible_packet_ids.read();
        let row = view
            .selected_packet
            .and_then(|id| packet_index(&ids, id))
            .unwrap_or(0);
        self.packet_scroll
            .scroll_to_item(row, ScrollStrategy::Nearest);
    }

    pub(super) fn inspect_byte(&mut self, offset: usize) {
        let analysis = if let Some(session) = &mut self.live_session {
            &mut session.analysis
        } else if let Some(session) = &mut self.session {
            &mut session.analysis
        } else {
            return;
        };
        let Some((packet, nodes)) = &analysis.detail_cache else {
            return;
        };
        if Some(*packet) != analysis.view.selected_packet {
            return;
        }
        let Some(mut path) = field_path(nodes, offset) else {
            return;
        };
        let Some(field) = path.pop() else {
            return;
        };
        for parent in path {
            analysis
                .expanded_detail_types
                .insert(parent.label.to_string());
            analysis.view.expanded_detail_nodes.insert(parent.id.0);
        }
        analysis.view.selected_detail_node = Some(field.id.0);
        analysis.view.highlighted_bytes = field.byte_range.clone();
        let tree = TreeView::new("packet-details-navigation").nodes(
            nodes
                .iter()
                .map(|node| detail_tree_node(node, &analysis.view, &analysis.expanded_detail_types))
                .collect(),
        );
        let selected = field.id.0.to_string();
        if let Some(index) = tree
            .visible_node_ids()
            .iter()
            .position(|id| id.as_ref() == selected)
        {
            self.inspector.details.scroll_to_item(index);
        }
    }
}

// Ranges can overlap (frame, protocol, field, checksum) and some parents have no range.
fn field_path(nodes: &[PacketDetailNode], offset: usize) -> Option<Vec<&PacketDetailNode>> {
    fn visit<'a>(
        nodes: &'a [PacketDetailNode],
        offset: usize,
        path: &mut Vec<&'a PacketDetailNode>,
        best: &mut Vec<&'a PacketDetailNode>,
        shortest: &mut usize,
    ) {
        for node in nodes {
            path.push(node);
            if let Some(range) = &node.byte_range
                && range.offset <= offset
                && range.end().is_some_and(|end| offset < end)
                && (range.length < *shortest
                    || (range.length == *shortest && path.len() > best.len()))
            {
                best.clone_from(path);
                *shortest = range.length;
            }
            visit(&node.children, offset, path, best, shortest);
            path.pop();
        }
    }
    let mut best = Vec::new();
    let mut shortest = usize::MAX;
    visit(nodes, offset, &mut Vec::new(), &mut best, &mut shortest);
    (!best.is_empty()).then_some(best)
}
