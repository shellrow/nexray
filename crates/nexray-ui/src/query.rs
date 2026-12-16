use super::packet_list::{PacketTableRow, SearchDirection, find_summary_match};
use super::workspace::InspectorScroll;
use super::{
    AnalysisTab, FilterOperation, FilterProgress, FilterResult, NexrayRoot, StatisticsScope,
    TimeDisplayMode,
};
use gpui::{
    Context, InteractiveElement as _, KeyDownEvent, ParentElement as _, ScrollStrategy,
    Styled as _, UniformListScrollHandle, div, px,
};
use guic::components::SelectMenuWidth;
use guic::prelude::{Button, ComponentSize, Select, SelectItem, Theme};
use nexray_analysis::flow::FlowAggregator;
use nexray_analysis::stats::StatisticsAggregator;
use nexray_core::CancellationToken;
use nexray_filter::{compile, scan_progressive};
use parking_lot::RwLock;
use std::collections::VecDeque;
use std::sync::Arc;

impl NexrayRoot {
    pub(super) fn cancel_filter(&mut self) {
        if let Some(operation) = &self.filter_operation {
            operation.cancellation.cancel();
            self.status_message = "Cancelling display filter scan…".to_owned();
        }
    }

    pub(super) fn supersede_filter_scan(&mut self) {
        if let Some(operation) = self.filter_operation.take() {
            operation.cancellation.cancel();
        }
    }

    pub(super) fn apply_display_filter(&mut self, cx: &mut Context<Self>) {
        let source = self
            .display_filter_input
            .read(cx)
            .current_value()
            .trim()
            .to_owned();
        self.start_presentation_scan(source, self.settings_file.settings.time_display_mode, cx);
    }

    pub(super) fn start_presentation_scan(
        &mut self,
        source: String,
        time_mode: TimeDisplayMode,
        cx: &mut Context<Self>,
    ) {
        // An invalid replacement also supersedes a scan still in flight.
        self.supersede_filter_scan();
        let compiled = match compile(if source.is_empty() {
            "frame.len >= 0"
        } else {
            &source
        }) {
            Ok(compiled) => compiled,
            Err(error) => {
                self.filter_error = Some(format!(
                    "{} (bytes {}..{})",
                    error.0.message, error.0.start, error.0.end
                ));
                return;
            }
        };
        let (session_id, store) = if let Some(session) = &self.live_session {
            (session.view.session_id, Arc::clone(&session.store))
        } else if let Some(session) = &self.session {
            (session.view.session_id, Arc::clone(&session.store))
        } else {
            return;
        };
        let operation_id = self.next_filter_operation_id;
        self.next_filter_operation_id = self.next_filter_operation_id.saturating_add(1);
        let cancellation = CancellationToken::default();
        let progress = Arc::new(RwLock::new(FilterProgress::default()));
        self.filter_operation = Some(FilterOperation {
            id: operation_id,
            cancellation: cancellation.clone(),
            progress: Arc::clone(&progress),
        });
        self.filter_error = None;
        self.status_message = format!("Scanning display filter: {source}");
        let capture_start = self
            .live_session
            .as_ref()
            .and_then(|session| session.capture_start);
        cx.spawn(async move |this, cx| {
            let source_for_scan = source.clone();
            let compiled_for_scan = compiled.clone();
            let result = cx
                .background_executor()
                .spawn(async move {
                    if cancellation.is_cancelled() {
                        return None;
                    }
                    let (metadata, records) = store.snapshot_records();
                    let mut matching_packets = 0_usize;
                    let ids = scan_progressive(
                        &compiled_for_scan,
                        &records,
                        &cancellation,
                        8_192,
                        |update| {
                            matching_packets =
                                matching_packets.saturating_add(update.matching_packet_ids.len());
                            *progress.write() = FilterProgress {
                                scanned_packets: update.scanned_packets,
                                total_packets: update.total_packets,
                                matching_packets,
                            };
                        },
                    );
                    if cancellation.is_cancelled() {
                        return None;
                    }
                    let capture_start = capture_start.unwrap_or_else(|| {
                        records
                            .first()
                            .map_or(0, |packet| packet.timestamp.unix_nanos)
                    });
                    let mut rows = VecDeque::with_capacity(ids.len());
                    let mut previous = None;
                    let mut statistics = StatisticsAggregator::new(1_000_000_000)?;
                    let mut flows = FlowAggregator::new();
                    // scan_progressive emits IDs in the same order as the snapshot.
                    let mut matches = ids.iter().copied().peekable();
                    for packet in &records {
                        if cancellation.is_cancelled() {
                            return None;
                        }
                        if matches.next_if_eq(&packet.id).is_none() {
                            continue;
                        }
                        rows.push_back(PacketTableRow::from_packet_with_time(
                            packet,
                            capture_start,
                            previous,
                            time_mode,
                        ));
                        previous = Some(packet.timestamp.unix_nanos);
                        if !source_for_scan.is_empty() {
                            statistics.observe(packet);
                            flows.observe(packet);
                        }
                    }
                    Some(FilterResult {
                        capture_start,
                        time_mode,
                        session_id,
                        source: source_for_scan,
                        compiled: compiled_for_scan,
                        generation: metadata.generation,
                        visible_packet_ids: ids.into_iter().collect(),
                        table_rows: rows,
                        statistics,
                        flows,
                    })
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.filter_operation.as_ref().map(|operation| operation.id)
                    != Some(operation_id)
                {
                    return;
                }
                let cancelled = this
                    .filter_operation
                    .take()
                    .is_some_and(|operation| operation.cancellation.is_cancelled());
                let result = result.filter(|_| !cancelled);
                let Some(result) = result else {
                    this.status_message = "Display filter scan cancelled".to_owned();
                    cx.notify();
                    return;
                };
                let source = result.source.clone();
                if this.install_filter_result(result) {
                    this.reveal_filtered_selection();
                    if source.is_empty() {
                        this.status_message = "Display filter cleared".to_owned();
                        this.persist_settings();
                    } else {
                        this.status_message = format!("Applied display filter: {source}");
                        this.remember_recent_filter(source);
                    }
                } else {
                    this.status_message =
                        "Discarded display filter result because the session changed".to_owned();
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn install_filter_result(&mut self, result: FilterResult) -> bool {
        if let Some(session) = &mut self.live_session
            && session.view.session_id == result.session_id
        {
            session.view.applied_filter = (!result.source.is_empty()).then_some(result.compiled);
            if session.view.applied_filter.is_none() {
                session.view.statistics_scope = StatisticsScope::AllPackets;
            }
            session.view.display_filter_text = result.source;
            self.settings_file.settings.time_display_mode = result.time_mode;
            *session.view.visible_packet_ids.write() = result.visible_packet_ids;
            session.view.reconcile_selection();
            *session.table_rows.write() = result.table_rows;
            let filtered = session.view.applied_filter.is_some();
            session.filtered_statistics = filtered.then_some(result.statistics);
            session.filtered_flows = filtered.then_some(result.flows);
            if result.generation != 0 {
                session.capture_start.get_or_insert(result.capture_start);
            }
            session.presented_generation = result.generation;
            session.refresh(result.time_mode);
            return true;
        }
        if let Some(session) = &mut self.session
            && session.view.session_id == result.session_id
        {
            session.view.applied_filter = (!result.source.is_empty()).then_some(result.compiled);
            if session.view.applied_filter.is_none() {
                session.view.statistics_scope = StatisticsScope::AllPackets;
            }
            session.view.display_filter_text = result.source;
            self.settings_file.settings.time_display_mode = result.time_mode;
            *session.view.visible_packet_ids.write() = result.visible_packet_ids;
            session.view.reconcile_selection();
            *session.table_rows.write() = result.table_rows;
            let filtered = session.view.applied_filter.is_some();
            session.filtered_statistics = filtered.then_some(result.statistics);
            session.filtered_flows = filtered.then_some(result.flows);
            return true;
        }
        false
    }

    pub(super) fn clear_display_filter(&mut self, cx: &mut Context<Self>) {
        self.replace_display_filter_input(String::new(), cx);
        self.filter_error = None;
        self.start_presentation_scan(
            String::new(),
            self.settings_file.settings.time_display_mode,
            cx,
        );
    }

    pub(super) fn replace_display_filter_input(&mut self, source: String, cx: &mut Context<Self>) {
        self.display_filter_input
            .update(cx, |input, cx| input.set_value(source, cx));
    }

    pub(super) fn reset_session_controls(&mut self, cx: &mut Context<Self>) {
        self.interface_selection_open = false;
        self.analysis_page = 0;
        self.replace_display_filter_input(String::new(), cx);
        let status = self.status_message.clone();
        self.clear_packet_search(cx);
        self.status_message = status;
        self.filter_error = None;
        self.time_display_expanded = false;
        self.recent_filter_expanded = false;
        self.packet_scroll = UniformListScrollHandle::new();
        self.inspector = InspectorScroll::default();
        if let Some(session) = &mut self.session {
            let first = session.view.visible_packet_ids.read().front().copied();
            if let Some(id) = first {
                session.view.select(id);
                session.analysis.refresh_detail_cache(&session.store);
            }
        }
    }

    pub(super) fn apply_filter_text(&mut self, source: String, cx: &mut Context<Self>) {
        self.replace_display_filter_input(source, cx);
        self.apply_display_filter(cx);
    }

    fn restore_applied_filter_text(&mut self, cx: &mut Context<Self>) {
        let source = self
            .live_session
            .as_ref()
            .map(|session| session.view.display_filter_text.clone())
            .or_else(|| {
                self.session
                    .as_ref()
                    .map(|session| session.view.display_filter_text.clone())
            })
            .unwrap_or_default();
        self.replace_display_filter_input(source, cx);
        self.filter_error = None;
        self.status_message = "Restored the applied display filter".to_owned();
    }

    fn display_filter_bar(&self, cx: &mut Context<Self>) -> gpui::Div {
        let input = self.display_filter_input.clone();
        let root = cx.weak_entity();
        div()
            .key_context("NexrayDisplayFilter")
            .on_key_down(move |event: &KeyDownEvent, _, cx| {
                if input.read(cx).is_composing() {
                    return;
                }
                let handled = match event.keystroke.key.as_str() {
                    "enter" => root
                        .update(cx, |this, cx| {
                            this.apply_display_filter(cx);
                            cx.notify();
                        })
                        .is_ok(),
                    "escape" => root
                        .update(cx, |this, cx| {
                            this.restore_applied_filter_text(cx);
                            cx.notify();
                        })
                        .is_ok(),
                    _ => false,
                };
                if handled {
                    cx.stop_propagation();
                }
            })
            .min_w_0()
            .flex_1()
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .w_full()
                    .flex()
                    .gap_2()
                    .child(
                        div()
                            .min_w_0()
                            .flex_1()
                            .child(self.display_filter_input.clone()),
                    )
                    .child(
                        Button::new("Apply")
                            .accessible_label("Apply display filter")
                            .size(ComponentSize::Small)
                            .primary()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.apply_display_filter(cx);
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("×")
                            .id("clear-display-filter")
                            .accessible_label("Clear display filter")
                            .size(ComponentSize::Small)
                            .ghost()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.clear_display_filter(cx);
                                cx.notify();
                            }))
                            .tooltip("Clear display filter"),
                    )
                    .child({
                        let filters = Arc::new(self.settings_file.settings.recent_filters.clone());
                        div()
                            .text_size(px(Theme::global(cx).typography.text_sm))
                            .child(
                                Select::new("recent-display-filters")
                                    .focusable(self.control_focus["recent-display-filters"].clone())
                                    .placeholder("History")
                                    .width(px(94.0))
                                    .menu_width(SelectMenuWidth::Fixed(px(340.0)))
                                    .disabled(filters.is_empty())
                                    .accessible_label("Recent display filters")
                                    .size(ComponentSize::Small)
                                    .expanded(self.recent_filter_expanded)
                                    .items(
                                        filters
                                            .iter()
                                            .enumerate()
                                            .map(|(index, filter)| {
                                                SelectItem::new(index.to_string(), filter.clone())
                                            })
                                            .collect(),
                                    )
                                    .on_toggle(cx.listener(|this, expanded, _, cx| {
                                        this.recent_filter_expanded = *expanded;
                                        if *expanded {
                                            this.time_display_expanded = false;
                                        }
                                        cx.notify();
                                    }))
                                    .on_select({
                                        let root = cx.weak_entity();
                                        move |selected, _, cx| {
                                            cx.stop_propagation();
                                            let Some(filter) = filters.get(*selected).cloned()
                                            else {
                                                return;
                                            };
                                            let _ = root.update(cx, |this, cx| {
                                                this.recent_filter_expanded = false;
                                                this.apply_filter_text(filter, cx);
                                                cx.notify();
                                            });
                                        }
                                    }),
                            )
                    }),
            )
    }

    pub(super) fn find_packet_summary(
        &mut self,
        direction: SearchDirection,
        cx: &mut Context<Self>,
    ) {
        let query = self
            .packet_search_input
            .read(cx)
            .current_value()
            .trim()
            .to_owned();
        if query.is_empty() {
            self.status_message = "Enter a packet summary search term".to_owned();
            return;
        }

        let (rows, selected) = if let Some(session) = &self.live_session {
            (
                Arc::clone(&session.table_rows),
                session.view.selected_packet,
            )
        } else if let Some(session) = &self.session {
            (
                Arc::clone(&session.table_rows),
                session.view.selected_packet,
            )
        } else {
            self.status_message = "Open or capture packets before searching".to_owned();
            return;
        };
        let result = find_summary_match(&rows.read(), &query, selected, direction);
        let Some(result) = result else {
            self.status_message = format!("No packet summaries match “{query}”");
            return;
        };

        self.set_analysis_tab(AnalysisTab::Packets);
        self.select_packet_with_intent(result.packet_id, false, false);
        self.packet_scroll
            .scroll_to_item_with_offset(result.row_index, ScrollStrategy::Top, 2);
        self.status_message = format!(
            "Summary match {} of {} for “{query}”",
            result.match_ordinal, result.match_count
        );
    }

    pub(super) fn clear_packet_search(&mut self, cx: &mut Context<Self>) {
        self.packet_search_input
            .update(cx, |input, cx| input.set_value("", cx));
        self.status_message = "Packet summary search cleared".to_owned();
    }

    fn packet_search_bar(&self, cx: &mut Context<Self>) -> gpui::Div {
        let input = self.packet_search_input.clone();
        let root = cx.weak_entity();
        div()
            .key_context("NexrayPacketSummarySearch")
            .on_key_down(move |event: &KeyDownEvent, _, cx| {
                if input.read(cx).is_composing() {
                    return;
                }
                let direction = match event.keystroke.key.as_str() {
                    "enter" if event.keystroke.modifiers.shift => Some(SearchDirection::Previous),
                    "enter" => Some(SearchDirection::Next),
                    "escape" => {
                        let handled = root
                            .update(cx, |this, cx| {
                                this.clear_packet_search(cx);
                                cx.notify();
                            })
                            .is_ok();
                        if handled {
                            cx.stop_propagation();
                        }
                        return;
                    }
                    _ => None,
                };
                if direction.is_some_and(|direction| {
                    root.update(cx, |this, cx| {
                        this.find_packet_summary(direction, cx);
                        cx.notify();
                    })
                    .is_ok()
                }) {
                    cx.stop_propagation();
                }
            })
            .w(px(300.0))
            .flex_shrink_0()
            .flex()
            .items_center()
            .gap_1()
            .child(
                div()
                    .min_w_0()
                    .flex_1()
                    .child(self.packet_search_input.clone()),
            )
            .child(
                Button::new("↑")
                    .id("search-↑")
                    .accessible_label("Previous match")
                    .size(ComponentSize::Small)
                    .ghost()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.find_packet_summary(SearchDirection::Previous, cx);
                        cx.notify();
                    }))
                    .tooltip("Previous match (Shift+Enter)"),
            )
            .child(
                Button::new("↓")
                    .id("search-↓")
                    .accessible_label("Next match")
                    .size(ComponentSize::Small)
                    .ghost()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.find_packet_summary(SearchDirection::Next, cx);
                        cx.notify();
                    }))
                    .tooltip("Next match (Enter)"),
            )
            .child(
                Button::new("×")
                    .id("search-×")
                    .accessible_label("Clear search")
                    .size(ComponentSize::Small)
                    .ghost()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.clear_packet_search(cx);
                        cx.notify();
                    }))
                    .tooltip("Clear search (Esc)"),
            )
    }

    pub(super) fn query_bars(&self, cx: &mut Context<Self>) -> gpui::Div {
        div()
            .w_full()
            .flex()
            .items_center()
            .gap_2()
            .child(self.display_filter_bar(cx))
            .child(self.packet_search_bar(cx))
            .child(
                div()
                    .text_size(px(Theme::global(cx).typography.text_sm))
                    .child(
                        Select::new("time-display-mode")
                            .disabled(self.load_operation.is_some())
                            .focusable(self.control_focus["time-display-mode"].clone())
                            .width(px(106.0))
                            .menu_width(SelectMenuWidth::MatchTrigger)
                            .accessible_label("Packet time display")
                            .size(ComponentSize::Small)
                            .selected(Some(self.settings_file.settings.time_display_mode as usize))
                            .expanded(self.time_display_expanded)
                            .items(vec![
                                SelectItem::new("relative", "Relative"),
                                SelectItem::new("delta", "Delta"),
                                SelectItem::new("local", "Local"),
                                SelectItem::new("utc", "UTC"),
                            ])
                            .on_toggle(cx.listener(|this, expanded, _, cx| {
                                this.time_display_expanded = *expanded;
                                if *expanded {
                                    this.recent_filter_expanded = false;
                                }
                                cx.notify();
                            }))
                            .on_select(cx.listener(|this, selected, _, cx| {
                                // GUIC overlay clicks must not activate controls underneath.
                                cx.stop_propagation();
                                let mode = match selected {
                                    0 => TimeDisplayMode::Relative,
                                    1 => TimeDisplayMode::Delta,
                                    2 => TimeDisplayMode::Local,
                                    3 => TimeDisplayMode::Utc,
                                    _ => return,
                                };
                                let source = this
                                    .live_session
                                    .as_ref()
                                    .map(|s| &s.view)
                                    .or_else(|| this.session.as_ref().map(|s| &s.view))
                                    .map(|view| view.display_filter_text.clone());
                                if let Some(source) = source {
                                    this.start_presentation_scan(source, mode, cx);
                                } else {
                                    this.settings_file.settings.time_display_mode = mode;
                                }
                                this.time_display_expanded = false;
                                this.persist_settings();
                                this.status_message = format!("Packet time display: {mode:?}");
                                cx.notify();
                            })),
                    ),
            )
    }
}
