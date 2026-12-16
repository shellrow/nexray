#[cfg(not(target_os = "macos"))]
use super::FocusApplicationMenu;
use super::analysis_layout::{CompactTable, TABLE_ROW_HEIGHT};
use super::analysis_views::{conversations_table, endpoints_table, statistics_view};
use super::inspector::packet_inspector;
use super::packet_list::packet_table;
#[cfg(target_os = "linux")]
use super::window_chrome;
#[cfg(target_os = "windows")]
use super::windows_titlebar;
use super::workspace::fitted_bytes_per_row;
use super::{
    AnalysisTab, ApplyDisplayFilter, ClearDisplayFilter, CloseUtilityView, CloseWindow,
    ExportDisplayed, ExportScope, ExportSelected, FindPacketSummary, JumpToLatest, NexrayRoot,
    OpenCapture, QuitApplication, RefreshInterfaces, SaveCapture, SaveCaptureAs, ShowAbout,
    ShowConversations, ShowDiagnostics, ShowEndpoints, ShowFilterHelp, ShowPackets, ShowSettings,
    ShowStatistics, StatisticsScope, ToggleCapture, UtilityView,
};
use gpui::prelude::FluentBuilder as _;
use gpui::{
    Context, Focusable as _, InteractiveElement as _, IntoElement, ParentElement as _, Render,
    StatefulInteractiveElement as _, Styled as _, Window, div, px,
};
use guic::core::{AccessibilityElementExt as _, AccessibilityProps, Role};
use guic::prelude::{
    Button, ComponentSize, DataColumn, DataRow, DataTable, DataTableState, Label, Theme,
};
use nexray_analysis::flow::FlowAggregator;
use std::sync::Arc;

pub(super) fn packet_workspace_dimensions(
    viewport_height: f32,
    inspector_percent: u8,
    live_extra_height: f32,
) -> (f32, f32) {
    let workspace_height = (viewport_height - 104.0 - live_extra_height.max(0.0)).max(300.0);
    let ratio = f32::from(inspector_percent.clamp(25, 70)) / 100.0;
    let inspector_height = (workspace_height * ratio).max(150.0);
    // The packet table adds a 30 px header, a 1 px separator, and two 1 px
    // borders around the list. Reserve the 8 px gap above the inspector too.
    let available = workspace_height - 41.0;
    // Give any fractional row to the inspector so keyboard paging lands on whole rows.
    let rows = ((available - inspector_height) / TABLE_ROW_HEIGHT)
        .floor()
        .max(2.0);
    let packet_list_height = rows * TABLE_ROW_HEIGHT;
    (packet_list_height, available - packet_list_height)
}

impl Render for NexrayRoot {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = Theme::global(cx).clone();
        let saving = self.save_operation.is_some();
        let loading = self.load_operation.is_some();
        let viewport_height = window.viewport_size().height.as_f32();
        #[cfg(target_os = "windows")]
        let viewport_height = viewport_height - windows_titlebar::TITLEBAR_HEIGHT;
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        let viewport_height = viewport_height - 32.0;
        #[cfg(target_os = "linux")]
        let viewport_height = viewport_height
            - if window_chrome::needs_titlebar(window.window_decorations(), window.is_fullscreen())
            {
                36.0
            } else {
                0.0
            };
        let width = window.viewport_size().width.as_f32() - 16.0;
        let live_extra_height = if self.live_session.is_some() {
            48.0
        } else {
            0.0
        };
        let bytes_per_row =
            fitted_bytes_per_row(width, self.settings_file.settings.hex_bytes_per_row);
        if self.inspector.columns != bytes_per_row {
            self.inspector.columns = bytes_per_row;
            let view = self
                .live_session
                .as_ref()
                .map(|s| &s.view)
                .or_else(|| self.session.as_ref().map(|s| &s.view));
            self.inspector
                .reveal(view.and_then(|v| v.highlighted_bytes.as_ref()));
        }
        let (packet_list_height, inspector_height) = packet_workspace_dimensions(
            viewport_height,
            self.settings_file.settings.inspector_height_percent,
            live_extra_height,
        );
        let can_recover = !loading
            && !self.recovery_files.is_empty()
            && self.session.is_none()
            && self.live_session.is_none();
        let load_preview_rows = self.load_operation.as_ref().map(|operation| {
            operation
                .preview_rows
                .read()
                .iter()
                .map(|row| DataRow::new(row.id.to_string(), row.cells.to_vec()))
                .collect::<Vec<_>>()
        });
        let body = if let Some(utility_view) = self.utility_view {
            self.utility_panel(utility_view, cx)
        } else if let Some((session, store, source)) = self
            .live_session
            .as_ref()
            .map(|s| (&s.analysis, &s.store, &s.source))
            .or_else(|| {
                self.session
                    .as_ref()
                    .map(|s| (&s.analysis, &s.store, &s.source))
            })
            .filter(|_| !self.interface_selection_open)
        {
            let statistics = || match &self.live_session {
                Some(s) => s.statistics.lock().snapshot(),
                None => self
                    .session
                    .as_ref()
                    .expect("file session")
                    .statistics
                    .snapshot(),
            };
            let flows = || match &self.live_session {
                Some(s) => s.flows.lock().snapshot(),
                None => self
                    .session
                    .as_ref()
                    .expect("file session")
                    .flows
                    .snapshot(),
            };
            let active_tab = session.view.active_analysis_tab;
            let analysis = match active_tab {
                AnalysisTab::Packets => div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .flex_shrink_0()
                    .child(packet_table(
                        Arc::clone(&session.table_rows),
                        &session.view,
                        cx.weak_entity(),
                        theme.clone(),
                        packet_list_height,
                        self,
                        width,
                    ))
                    .child(packet_inspector(
                        store,
                        session,
                        cx.weak_entity(),
                        theme.clone(),
                        &self.inspector,
                        inspector_height,
                        self.control_focus["details"].clone(),
                    ))
                    .into_any_element(),
                AnalysisTab::Conversations => {
                    conversations_table(flows(), self.analysis_page, cx.weak_entity())
                }
                AnalysisTab::Endpoints => {
                    endpoints_table(&statistics(), self.analysis_page, cx.weak_entity())
                }
                AnalysisTab::Statistics => {
                    if session.view.statistics_scope == StatisticsScope::DisplayedPackets
                        && let Some(filtered) = &session.filtered_statistics
                    {
                        statistics_view(
                            &filtered.snapshot(),
                            session
                                .filtered_flows
                                .as_ref()
                                .map(FlowAggregator::snapshot)
                                .unwrap_or_default(),
                            StatisticsScope::DisplayedPackets,
                            true,
                            cx.weak_entity(),
                        )
                    } else {
                        statistics_view(
                            &statistics(),
                            flows(),
                            StatisticsScope::AllPackets,
                            session.filtered_statistics.is_some(),
                            cx.weak_entity(),
                        )
                    }
                }
            };
            let expired = active_tab == AnalysisTab::Statistics
                && session.view.applied_filter.is_some()
                && session.filtered_statistics.is_none();
            div().size_full().flex().flex_col().gap_1()
                .child(self.session_toolbar(&session.view, source, cx))
                .when_some(self.live_session.as_ref(), |panel, live| {
                    panel.child(self.live_status(live, &theme, cx))
                })
                .child(self.query_bars(cx))
                .when(expired, |panel| panel.child(Label::new(
                    "Displayed statistics expired after retention. Stop capture and reapply the filter to refresh."
                )))
                .child(analysis)
        } else {
            div()
                .size_full()
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div().w_full().flex().items_center().justify_between()
                    .child(div().flex().items_center().gap_3()
                        .child(div().text_size(px(18.0)).font_weight(gpui::FontWeight::SEMIBOLD).child("Capture interfaces"))
                        .child(div().text_color(theme.muted_foreground()).child(format!("{} detected", self.interfaces.len())))
                        .when(self.active_session_id().is_some(), |actions| {
                        actions.child(Button::new("Return to Capture")
                            .size(ComponentSize::Small)
                            .secondary()
                            .on_click(cx.listener(|this, _, window, cx| { this.workspace_focus.focus(window,cx); this.return_to_capture(cx); })))
                    }))
                    .child(
                        div()
                            .flex()
                            .gap_1()
                            .child(
                                Button::new("Open capture…")
                                    .size(ComponentSize::Small)
                                    .secondary()
                                    .disabled(saving || loading)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.choose_capture(window, cx);
                                    })),
                            )
                            .child(
                                Button::new("Refresh")
                                    .size(ComponentSize::Small)
                                    .secondary()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.refresh_interfaces();
                                        cx.notify();
                                    })),
                            )
                            .when(can_recover, |actions| {
                                actions.child(
                                    Button::new("Recover")
                                        .size(ComponentSize::Small)
                                        .secondary()
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.workspace_focus.focus(window,cx);
                                            this.recover_latest_capture(cx)
                                        })),
                                )
                            })
                            .when(loading, |actions| {
                                actions.child(
                                    Button::new("Cancel Open")
                                        .size(ComponentSize::Small)
                                        .danger()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.cancel_load();
                                            cx.notify();
                                        })),
                                )
                            })
                            .child(
                                Button::new("Start Capture")
                                    .size(ComponentSize::Small)
                                    .primary()
                                    .disabled(loading || !self.capture_capabilities.live_capture ||
                                        self.selected_adapter().is_none_or(|adapter| adapter.capture_unavailable_reason.is_some()))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.request_toggle_capture(window, cx);
                                    })),
                            ),
                    ),
                )
                .child(div().py_2().px_2().bg(theme.muted()).rounded(px(theme.radius.md)).child(self.capture_options(cx)))
                .when_some(load_preview_rows, |home, rows| {
                    home.child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(Label::new("Opening capture").secondary(
                                "Rows appear progressively; only the newest 5,000 preview rows are retained.",
                            ))
                            .child(
                                DataTable::new("capture-open-preview")
                                    .columns(vec![
                                        DataColumn::new("number", "No.").width(80.0),
                                        DataColumn::new("time", "Time").width(120.0),
                                        DataColumn::new("source", "Source").width(180.0),
                                        DataColumn::new("destination", "Destination").width(180.0),
                                        DataColumn::new("protocol", "Protocol").width(100.0),
                                        DataColumn::new("length", "Length").width(90.0),
                                        DataColumn::new("info", "Info").width(360.0),
                                    ])
                                    .rows(rows)
                                    .row_height(28.0)
                                    .max_height((viewport_height - 260.0).max(240.0))
                                    .state(DataTableState::Ready),
                            ),
                    )
                })
                .when(!loading, |home| home
                .child(self.interface_summary(&theme))
                .child(
                    CompactTable::new("interface-list", vec![
                            DataColumn::new("name", "Interface").width((width*0.25).max(170.0)),
                            DataColumn::new("state", "State").width(108.0),
                            DataColumn::new("default", "Route").width(80.0),
                            DataColumn::new("addresses", "Addresses").width((width*0.75-458.0).max(170.0)),
                            DataColumn::new("mac", "MAC address").width(164.0),
                            DataColumn::new("mtu", "MTU").width(100.0),
                        ], self.interface_rows())
                        .scrollable()
                        .focusable(self.control_focus["interfaces"].clone())
                        .empty_message("No network interfaces were found")
                        .on_row_select(cx.listener(|this, id: &gpui::SharedString, _, cx| {
                            this.selected_interface = Some(id.to_string());
                            this.status_message = this.interfaces.iter().find(|interface| interface.name.as_ref() == id.as_ref())
                                .and_then(|interface| interface.capture_unavailable_reason)
                                .map_or_else(|| format!("Selected interface: {id}"), str::to_owned);
                            cx.notify();
                        })),
                )
                .when(!self.settings_file.settings.recent_files.is_empty(), |home| home.child(self.recent_captures(saving, cx))))
        };
        let root = div()
            .text_size(px(
                (theme.typography.text_sm + theme.typography.text_md) / 2.0
            ))
            .line_height(px(20.0))
            .track_focus(&self.workspace_focus)
            .size_full()
            .flex()
            .flex_col()
            .bg(theme.background())
            .text_color(theme.foreground())
            .on_action(cx.listener(|this, _: &CloseWindow, window, cx| {
                if this.request_window_close(window, cx) {
                    window.remove_window();
                }
            }))
            .on_action(cx.listener(|this, _: &QuitApplication, window, cx| {
                this.quit_after_close = true;
                if this.request_window_close(window, cx) {
                    cx.quit();
                }
                if !this.close_prompt_open {
                    this.quit_after_close = false;
                }
            }))
            .on_action(cx.listener(|this, _: &OpenCapture, window, cx| {
                this.choose_capture(window, cx);
            }))
            .on_action(cx.listener(|this, _: &SaveCaptureAs, _, cx| {
                this.save_capture_as(ExportScope::EntireSession, true, cx);
            }))
            .on_action(cx.listener(|this, _: &SaveCapture, _, cx| {
                this.save_capture(ExportScope::EntireSession, cx);
            }))
            .on_action(cx.listener(|this, _: &ExportDisplayed, _, cx| {
                this.save_capture(ExportScope::DisplayedPackets, cx);
            }))
            .on_action(cx.listener(|this, _: &ExportSelected, _, cx| {
                this.save_capture(ExportScope::SelectedPackets, cx);
            }))
            .on_action(cx.listener(|this, _: &ToggleCapture, window, cx| {
                this.request_toggle_capture(window, cx);
            }))
            .on_action(cx.listener(|this, _: &RefreshInterfaces, _, cx| {
                this.refresh_interfaces();
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ApplyDisplayFilter, _, cx| {
                this.apply_display_filter(cx);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ClearDisplayFilter, _, cx| {
                this.clear_display_filter(cx);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &FindPacketSummary, window, cx| {
                if this.active_session_id().is_none() {
                    this.status_message =
                        "Open a capture or start capturing to search packets".to_owned();
                    cx.notify();
                    return;
                }
                this.utility_view = None;
                this.interface_selection_open = false;
                cx.notify();
                let focus = this.packet_search_input.read(cx).focus_handle(cx);
                window.focus(&focus, cx);
            }))
            .on_action(cx.listener(|this, _: &JumpToLatest, _, cx| {
                this.jump_to_latest(cx);
            }))
            .on_action(cx.listener(|this, _: &ShowSettings, window, cx| {
                this.workspace_focus.focus(window, cx);
                this.utility_view = Some(UtilityView::Settings);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ShowDiagnostics, window, cx| {
                this.workspace_focus.focus(window, cx);
                this.utility_view = Some(UtilityView::Diagnostics);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ShowFilterHelp, window, cx| {
                this.workspace_focus.focus(window, cx);
                this.utility_view = Some(UtilityView::FilterHelp);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ShowAbout, window, cx| {
                this.workspace_focus.focus(window, cx);
                this.utility_view = Some(UtilityView::About);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &CloseUtilityView, window, cx| {
                this.workspace_focus.focus(window, cx);
                this.utility_view = None;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ShowPackets, window, cx| {
                this.show_analysis(AnalysisTab::Packets, window, cx);
            }))
            .on_action(cx.listener(|this, _: &ShowConversations, window, cx| {
                this.show_analysis(AnalysisTab::Conversations, window, cx);
            }))
            .on_action(cx.listener(|this, _: &ShowEndpoints, window, cx| {
                this.show_analysis(AnalysisTab::Endpoints, window, cx);
            }))
            .on_action(cx.listener(|this, _: &ShowStatistics, window, cx| {
                this.show_analysis(AnalysisTab::Statistics, window, cx);
            }));
        #[cfg(not(target_os = "macos"))]
        let mut root = root;
        let mut content = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .px_2()
            .py_1()
            .gap_1();
        #[cfg(target_os = "windows")]
        {
            root = root.child(self.render_windows_titlebar(window, cx));
        }
        #[cfg(target_os = "linux")]
        if window_chrome::needs_titlebar(window.window_decorations(), window.is_fullscreen()) {
            content = content.child(self.render_window_titlebar(window, cx));
        }
        #[cfg(not(target_os = "macos"))]
        {
            root = root.on_action(cx.listener(|this, _: &FocusApplicationMenu, window, cx| {
                if let Some(focus) = this.desktop_menu.first_trigger() {
                    window.focus(focus, cx);
                }
            }));
            #[cfg(not(target_os = "windows"))]
            {
                content = content.child(self.render_desktop_menu(cx));
            }
        }
        if let Some(error) = &self.startup_error {
            content = content.child(
                div()
                    .id("operation-error")
                    .accessibility(AccessibilityProps::new(Role::Alert).label(error.clone()))
                    .flex()
                    .gap_2()
                    .items_start()
                    .child(
                        div().flex_1().min_w_0().child(
                            guic::prelude::Alert::new(error.clone())
                                .title("Operation failed")
                                .danger(),
                        ),
                    )
                    .child(Button::new("Dismiss").size(ComponentSize::Small).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.startup_error = None;
                            cx.notify();
                        }),
                    )),
            );
        }
        let filter_error = self
            .filter_error
            .as_ref()
            .filter(|_| !self.interface_selection_open && self.utility_view.is_none());
        let footer_status = if let Some(operation) = &self.save_operation {
            let progress = *operation.progress.lock();
            format!(
                "Saving {} / {} packets ({} bytes)",
                progress.packets_written, operation.total_packets, progress.captured_bytes_written
            )
        } else if let Some(operation) = &self.load_operation {
            let progress = *operation.progress.lock();
            format!(
                "Opening {} · {} packets · {} / {} bytes",
                operation
                    .source
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("capture"),
                progress.packets_loaded,
                progress.captured_bytes_loaded,
                operation.total_bytes
            )
        } else if let Some(operation) = &self.filter_operation {
            let progress = *operation.progress.read();
            format!(
                "Filtering {} / {} packets · {} matches",
                progress.scanned_packets, progress.total_packets, progress.matching_packets
            )
        } else if let Some(error) = filter_error {
            format!("Invalid filter · {error}")
        } else {
            self.status_message.clone()
        };
        let content = content
            .child(
                div()
                    .id("workspace-scroll")
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .child(body),
            )
            .child(
                div()
                    .h(px(28.0))
                    .border_t_1()
                    .border_color(theme.border())
                    .px_1()
                    .text_size(px(theme.typography.text_sm))
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .text_size(px(theme.typography.text_sm))
                            .id("operation-status")
                            .debug_selector(|| "operation-status".to_owned())
                            .accessibility(
                                AccessibilityProps::new(if filter_error.is_some() {
                                    Role::Alert
                                } else {
                                    Role::Status
                                })
                                .label(footer_status.clone()),
                            )
                            .text_color(if filter_error.is_some() {
                                theme.danger()
                            } else {
                                theme.muted_foreground()
                            })
                            .child(footer_status),
                    )
                    .when_some(self.session_counts(), |bar, counts| {
                        bar.child(div().flex_shrink_0().child(counts))
                    })
                    .when(loading, |footer| {
                        footer.child(
                            Button::new("Cancel Open")
                                .id("footer-cancel-open")
                                .size(ComponentSize::Small)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.cancel_load();
                                    cx.notify();
                                })),
                        )
                    })
                    .when(saving, |footer| {
                        footer.child(
                            Button::new("Cancel Save")
                                .id("footer-cancel-save")
                                .size(ComponentSize::Small)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.cancel_save();
                                    cx.notify();
                                })),
                        )
                    })
                    .when(self.filter_operation.is_some(), |footer| {
                        footer.child(
                            Button::new("Cancel Scan")
                                .id("footer-cancel-scan")
                                .size(ComponentSize::Small)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.cancel_filter();
                                    cx.notify();
                                })),
                        )
                    }),
            );
        root.child(content)
    }
}
