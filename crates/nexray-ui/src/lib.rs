//! Native packet-analysis UI, session management, settings, and recovery.

#[cfg(not(target_os = "macos"))]
mod desktop_menu;
#[cfg(target_os = "linux")]
mod window_chrome;
#[cfg(target_os = "windows")]
mod windows_titlebar;

mod analysis_layout;
mod analysis_views;
mod file_actions;
mod file_dialog;
mod inspector;
mod live;
mod packet_list;
mod panels;
mod query;
mod recovery;
mod render;
mod services;
mod session;
mod settings;
mod text_input;
mod theme;
mod workspace;

#[cfg(test)]
mod review_tests;
#[cfg(test)]
mod tests;

pub use inspector::hex_rows;
pub use packet_list::extract_packet_table_cells;
pub use services::{
    AppServices, CaptureFileService, InterfaceService, LiveCaptureService, SessionService,
    SettingsService,
};
pub use session::{
    AnalysisTab, CaptureSessionViewState, FollowMode, SessionAnalysis, SessionModel, SessionSource,
    StatisticsScope,
};
pub use settings::{
    AppSettings, PacketColumn, PacketColumnSettings, SettingsError, SettingsFile, ThemePreference,
    TimeDisplayMode, WindowPlacement, saved_window_placement,
};

use analysis_views::analysis_tabs;
#[cfg(not(target_os = "macos"))]
use gpui::InteractiveElement as _;
use gpui::prelude::FluentBuilder as _;
use gpui::{
    AppContext as _, Context, Entity, ParentElement as _, PromptLevel, ScrollStrategy, Styled as _,
    UniformListScrollHandle, Window, actions, div, px,
};
#[cfg(target_os = "windows")]
use gpui::{KeyDownEvent, StatefulInteractiveElement as _};
#[cfg(target_os = "windows")]
use guic::core::{AccessibilityElementExt as _, AccessibilityProps, Role};
use guic::prelude::{Button, ComponentSize, TextInput, Theme, TreeView};
use inspector::detail_tree_node;
use live::LiveSessionModel;
use nexray_analysis::flow::FlowAggregator;
use nexray_analysis::stats::StatisticsAggregator;
use nexray_analysis::store::PacketStore;
use nexray_capture::{CaptureCapabilities, NexrayInterface, capture_capabilities};
use nexray_core::{ByteRange, CancellationToken, CaptureSessionId, PacketDetailNode, PacketId};
use nexray_file::SaveProgress;
use nexray_filter::CompiledFilter;
use packet_list::{PacketTableRow, columns_for_time};
use parking_lot::{Mutex, RwLock};
use recovery::discover_recovery_files;
use settings::{
    apply_theme_preference, remember_recent, settings_path, settings_read_path, system_is_dark,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;
use workspace::{InspectorScroll, selection_color};

actions!(
    nexray,
    [
        CloseWindow,
        QuitApplication,
        OpenCapture,
        SaveCapture,
        SaveCaptureAs,
        ExportDisplayed,
        ExportSelected,
        ToggleCapture,
        RefreshInterfaces,
        ApplyDisplayFilter,
        ClearDisplayFilter,
        FindPacketSummary,
        JumpToLatest,
        ShowSettings,
        ShowDiagnostics,
        ShowAbout,
        ShowFilterHelp,
        ShowPackets,
        ShowConversations,
        ShowEndpoints,
        ShowStatistics,
        CloseUtilityView,
        FocusApplicationMenu,
    ]
);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UtilityView {
    Settings,
    Diagnostics,
    About,
    FilterHelp,
}

const fn supported(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

#[derive(Clone, Debug)]
pub struct LaunchOptions {
    pub capture_file: Option<PathBuf>,
    pub interface: Option<String>,
    pub start_capture: bool,
    pub promiscuous: bool,
}

impl Default for LaunchOptions {
    fn default() -> Self {
        Self {
            capture_file: None,
            interface: None,
            start_capture: false,
            promiscuous: true,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExportScope {
    EntireSession,
    DisplayedPackets,
    SelectedPackets,
}

#[derive(Clone, Debug)]
struct SaveOperation {
    cancellation: CancellationToken,
    progress: Arc<Mutex<SaveProgress>>,
    total_packets: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct LoadProgress {
    packets_loaded: u64,
    captured_bytes_loaded: u64,
}

#[derive(Clone, Debug)]
struct LoadOperation {
    cancellation: CancellationToken,
    progress: Arc<Mutex<LoadProgress>>,
    source: PathBuf,
    total_bytes: u64,
    preview_rows: Arc<RwLock<VecDeque<PacketTableRow>>>,
}

#[derive(Clone, Copy, Debug, Default)]
struct FilterProgress {
    scanned_packets: usize,
    total_packets: usize,
    matching_packets: usize,
}

#[derive(Clone, Debug)]
struct FilterOperation {
    id: u64,
    cancellation: CancellationToken,
    progress: Arc<RwLock<FilterProgress>>,
}

struct FilterResult {
    capture_start: i128,
    time_mode: TimeDisplayMode,
    session_id: CaptureSessionId,
    source: String,
    compiled: CompiledFilter,
    generation: u64,
    visible_packet_ids: VecDeque<PacketId>,
    table_rows: VecDeque<PacketTableRow>,
    statistics: StatisticsAggregator,
    flows: FlowAggregator,
}

struct ExportSource {
    store: Arc<PacketStore>,
    included: Option<BTreeSet<PacketId>>,
    packet_count: u64,
}

pub struct NexrayRoot {
    analysis_page: usize,
    workspace_focus: gpui::FocusHandle,
    #[cfg(not(target_os = "macos"))]
    desktop_menu: desktop_menu::DesktopMenu,
    services: AppServices,
    interfaces: Vec<NexrayInterface>,
    selected_interface: Option<String>,
    interface_selection_open: bool,
    session: Option<SessionModel>,
    live_session: Option<LiveSessionModel>,
    startup_error: Option<String>,
    recent_errors: VecDeque<String>,
    capture_promiscuous: bool,
    capture_capabilities: CaptureCapabilities,
    packet_scroll: UniformListScrollHandle,
    inspector: InspectorScroll,
    status_message: String,
    save_operation: Option<SaveOperation>,
    load_operation: Option<LoadOperation>,
    filter_operation: Option<FilterOperation>,
    next_filter_operation_id: u64,
    recovery_files: Vec<PathBuf>,
    display_filter_input: Entity<TextInput>,
    packet_search_input: Entity<TextInput>,
    filter_error: Option<String>,
    close_prompt_open: bool,
    quit_after_close: bool,
    settings_file: SettingsFile,
    settings_path: Option<PathBuf>,
    time_display_expanded: bool,
    recent_filter_expanded: bool,
    retention_mode_expanded: bool,
    theme_expanded: bool,
    utility_view: Option<UtilityView>,
    control_focus: BTreeMap<&'static str, gpui::FocusHandle>,
}
impl NexrayRoot {
    pub fn new(options: LaunchOptions, cx: &mut Context<Self>) -> Self {
        Self::new_with_services(options, AppServices::default(), cx)
    }

    pub fn new_with_services(
        options: LaunchOptions,
        services: AppServices,
        cx: &mut Context<Self>,
    ) -> Self {
        text_input::init_key_bindings(cx);
        let interfaces = services.interfaces.discover();
        let capture_capabilities = capture_capabilities();
        let settings_path = settings_path();
        let (settings_file, settings_warning) = services
            .settings
            .load_with_recovery(settings_path.as_deref().map(settings_read_path).as_deref());
        // If the original could not be backed up, never overwrite it on exit.
        let settings_path = settings_path
            .filter(|path| settings_warning.is_none() || matches!(path.try_exists(), Ok(false)));
        let display_filter_input = cx.new(|cx| {
            TextInput::new("display-filter", cx)
                .placeholder("Display filter, e.g. tcp.dst_port == 443")
                .accessible_label("Display filter")
                .size(ComponentSize::Small)
        });
        let packet_search_input = cx.new(|cx| {
            TextInput::search("packet-summary-search", cx)
                .placeholder("Find in summaries")
                .accessible_label("Search packet summaries")
                .size(ComponentSize::Small)
        });
        let mut root = Self {
            analysis_page: 0,
            workspace_focus: cx.focus_handle(),
            #[cfg(not(target_os = "macos"))]
            desktop_menu: desktop_menu::DesktopMenu::new(cx),
            services,
            selected_interface: options.interface.or_else(|| {
                interfaces
                    .iter()
                    .find(|interface| interface.capture_unavailable_reason.is_none())
                    .map(|interface| interface.name.to_string())
            }),
            interfaces,
            interface_selection_open: false,
            session: None,
            live_session: None,
            startup_error: settings_warning,
            recent_errors: VecDeque::new(),
            capture_promiscuous: options.promiscuous
                && settings_file.settings.promiscuous
                && capture_capabilities.promiscuous_mode,
            capture_capabilities,
            packet_scroll: UniformListScrollHandle::new(),
            inspector: InspectorScroll::default(),
            status_message: "Ready".to_owned(),
            save_operation: None,
            load_operation: None,
            filter_operation: None,
            next_filter_operation_id: 1,
            recovery_files: discover_recovery_files(),
            display_filter_input,
            packet_search_input,
            filter_error: None,
            close_prompt_open: false,
            quit_after_close: false,
            settings_file,
            settings_path,
            time_display_expanded: false,
            recent_filter_expanded: false,
            retention_mode_expanded: false,
            theme_expanded: false,
            utility_view: None,
            control_focus: [
                "window-minimize",
                "window-maximize",
                "window-close",
                "promiscuous",
                "snapshot",
                "retention",
                "retention-mode",
                "utility-close",
                "settings-promiscuous",
                "settings-snapshot",
                "settings-retention",
                "settings-retention-mode",
                "theme-preference",
                "time-display-mode",
                "recent-display-filters",
                "inspector",
                "columns",
                "packets",
                "details",
                "interfaces",
            ]
            .into_iter()
            .map(|name| (name, cx.focus_handle().tab_stop(true)))
            .collect(),
        };
        if let Some(warning) = root.startup_error.clone() {
            root.recent_errors.push_front(warning);
        }
        apply_theme_preference(root.settings_file.settings.theme, cx);
        if let Some(path) = options.capture_file {
            root.open_capture_path(path, cx);
        }
        if options.start_capture && root.session.is_none() {
            root.start_capture();
        }
        cx.spawn(async move |this, cx| {
            let mut presented_live_status = None;
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(100))
                    .await;
                if this
                    .update(cx, |this, cx| {
                        if this.settings_file.settings.theme == ThemePreference::System {
                            let dark = system_is_dark(cx.window_appearance());
                            if dark != (Theme::global(cx).mode == guic::tokens::ThemeMode::Dark) {
                                apply_theme_preference(ThemePreference::System, cx);
                                cx.notify();
                            }
                        }
                        if let Some(session) = &mut this.live_session {
                            let status = session.presentation_status();
                            let status_changed = presented_live_status.as_ref() != Some(&status);
                            presented_live_status = Some(status);
                            let changed =
                                session.store.metadata().generation != session.presented_generation;
                            let failed = session.state() == nexray_core::CaptureState::Failed
                                || session
                                    .decode_worker
                                    .as_ref()
                                    .is_some_and(JoinHandle::is_finished);
                            let at_end = this.packet_scroll.is_scrolled_to_end().unwrap_or(true);
                            session.view.follow_mode =
                                resume_follow_mode(session.view.follow_mode, at_end);
                            if failed {
                                let message = match session.stop() {
                                    Ok(()) => "Capture backend stopped unexpectedly".to_owned(),
                                    Err(error) => format!("Capture stopped unexpectedly: {error}"),
                                };
                                session.refresh(this.settings_file.settings.time_display_mode);
                                this.report_error(message);
                                cx.notify();
                                return;
                            }
                            session.refresh(this.settings_file.settings.time_display_mode);
                            if changed && session.view.follow_mode == FollowMode::FollowingTail {
                                this.packet_scroll.scroll_to_bottom();
                            }
                            if changed
                                || status_changed
                                || this.save_operation.is_some()
                                || this.load_operation.is_some()
                                || this.filter_operation.is_some()
                            {
                                cx.notify();
                            }
                        } else {
                            presented_live_status = None;
                            if this.save_operation.is_some()
                                || this.load_operation.is_some()
                                || this.filter_operation.is_some()
                            {
                                cx.notify();
                            }
                        }
                    })
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();
        root
    }

    fn persist_settings(&mut self) {
        if let Some(path) = &self.settings_path
            && let Err(error) = self.services.settings.save(&self.settings_file, path)
        {
            self.report_error(error.to_string());
        }
    }

    fn report_error(&mut self, message: String) {
        self.recent_errors.retain(|entry| entry != &message);
        self.recent_errors.push_front(message.clone());
        self.recent_errors.truncate(20);
        self.status_message = message.clone();
        self.startup_error = Some(message);
    }

    fn remember_recent_file(&mut self, path: PathBuf) {
        if path.to_str().is_none() || path.as_os_str().len() > 4096 {
            return;
        }
        remember_recent(&mut self.settings_file.settings.recent_files, path, 12);
        self.persist_settings();
    }

    fn remember_recent_filter(&mut self, filter: String) {
        let recent = &mut self.settings_file.settings.recent_filters;
        remember_recent(recent, filter, 20);
        // Leave room in the 1 MiB settings file for escaped paths and preferences.
        while serde_json::to_vec(recent).is_ok_and(|bytes| bytes.len() > 512 * 1024) {
            recent.pop();
        }
        self.persist_settings();
    }

    fn active_session_id(&self) -> Option<CaptureSessionId> {
        self.live_session
            .as_ref()
            .map(|session| session.view.session_id)
            .or_else(|| self.session.as_ref().map(|session| session.view.session_id))
    }

    fn check_dialog_session(&mut self, expected: Option<CaptureSessionId>) -> bool {
        if self.active_session_id() == expected {
            true
        } else {
            self.report_error(
                "The capture changed while the dialog was open. Try again.".to_owned(),
            );
            false
        }
    }

    pub fn request_window_close(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        // Keep the completion handler alive until file I/O has finished or
        // cancellation has cleaned up its temporary output.
        if self.save_operation.is_some() || self.load_operation.is_some() {
            self.report_error(
                "Wait for file operations to finish, or cancel them before closing the window"
                    .to_owned(),
            );
            cx.notify();
            return false;
        }
        let bounds = window.window_bounds().get_bounds();
        self.settings_file.settings.window = Some(WindowPlacement {
            x: bounds.origin.x.as_f32() as i32,
            y: bounds.origin.y.as_f32() as i32,
            width: bounds.size.width.as_f32().max(900.0) as u32,
            height: bounds.size.height.as_f32().max(600.0) as u32,
        });
        // A read-only configuration directory must not trap the user in the app.
        self.persist_settings();
        let dirty = self
            .live_session
            .as_ref()
            .is_some_and(LiveSessionModel::needs_discard_confirmation);
        if !dirty {
            self.cancel_filter();
            return true;
        }
        if self.close_prompt_open {
            return false;
        }
        self.close_prompt_open = true;
        let expected_session = self.active_session_id();
        let confirmation = window.prompt(
            PromptLevel::Warning,
            "Close without saving the capture?",
            Some(
                "This stops capture and discards unsaved packets, including any still being processed.",
            ),
            &["Cancel", "Discard and Close"],
            cx,
        );
        cx.spawn_in(window, async move |this, cx| {
            let confirmed = confirmation.await == Ok(1);
            let _ = this.update_in(cx, |this, window, cx| {
                this.close_prompt_open = false;
                if confirmed && this.check_dialog_session(expected_session) {
                    if this.save_operation.is_some() || this.load_operation.is_some() {
                        this.report_error(
                            "Wait for file operations to finish before closing the window"
                                .to_owned(),
                        );
                        this.quit_after_close = false;
                        cx.notify();
                        return;
                    }
                    this.cancel_filter();
                    if let Some(session) = &mut this.live_session {
                        session.discard_recovery();
                    }
                    if this.quit_after_close {
                        cx.quit();
                    } else {
                        window.remove_window();
                    }
                }
                this.quit_after_close = false;
                cx.notify();
            });
        })
        .detach();
        false
    }

    fn show_interfaces(&mut self, cx: &mut Context<Self>) {
        if let Some(session) = &mut self.live_session {
            if let Err(error) = session.stop() {
                self.report_error(format!("Capture did not stop cleanly: {error}"));
                cx.notify();
                return;
            }
            session.refresh(self.settings_file.settings.time_display_mode);
        }
        self.interface_selection_open = true;
        self.set_utility_view(None);
        self.refresh_interfaces();
        self.status_message =
            "Select a capture interface · current session retained in memory".to_owned();
        cx.notify();
    }

    fn return_to_capture(&mut self, cx: &mut Context<Self>) {
        self.interface_selection_open = false;
        self.status_message = "Returned to the current capture".to_owned();
        cx.notify();
    }

    fn interfaces_button(&self, cx: &mut Context<Self>) -> Button {
        Button::new("Interfaces")
            .size(ComponentSize::Small)
            .secondary()
            .on_click(cx.listener(|this, _, window, cx| {
                this.workspace_focus.focus(window, cx);
                this.show_interfaces(cx);
            }))
    }

    fn start_capture(&mut self) {
        if self.load_operation.is_some() {
            self.report_error(
                "Wait for the capture file to open or cancel loading first".to_owned(),
            );
            return;
        }
        let Some(interface) = self.selected_interface.clone() else {
            self.report_error("Select a capture interface first".to_owned());
            return;
        };
        self.supersede_filter_scan();
        match LiveSessionModel::start(
            &interface,
            self.capture_promiscuous,
            self.settings_file.settings.snapshot_length,
            self.settings_file.settings.retention,
            self.services.capture.as_ref(),
            self.services.sessions.as_ref(),
        ) {
            Ok(session) => {
                if let Some(previous) = &mut self.live_session {
                    previous.discard_recovery();
                }
                self.session = None;
                self.live_session = Some(session);
                self.interface_selection_open = false;
                self.startup_error = None;
                self.status_message = "Capture running".to_owned();
            }
            Err(error) => {
                let guidance = error.guidance();
                self.report_error(format!(
                    "{}\n{}\n{}\n\nDetails: {error}",
                    guidance.title, guidance.explanation, guidance.remediation
                ));
            }
        }
    }

    fn request_toggle_capture(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.workspace_focus.focus(window, cx);
        if self.load_operation.is_some() {
            self.report_error(
                "Wait for the capture file to open or cancel loading first".to_owned(),
            );
            cx.notify();
            return;
        }
        // Decide once. A backend failure between two state reads must not turn
        // a stop request into a new capture that discards the previous one.
        if let Some(session) = &mut self.live_session
            && session.is_running()
        {
            match session.stop() {
                Ok(()) => {
                    session.refresh(self.settings_file.settings.time_display_mode);
                    self.status_message = "Capture stopped · session retained in memory".to_owned();
                }
                Err(error) => self.report_error(format!("Capture did not stop cleanly: {error}")),
            }
            cx.notify();
            return;
        }
        let needs_confirmation = self
            .live_session
            .as_ref()
            .is_some_and(LiveSessionModel::needs_discard_confirmation);
        if !needs_confirmation {
            let previous = self
                .live_session
                .as_ref()
                .map(|session| session.view.session_id);
            self.start_capture();
            if self
                .live_session
                .as_ref()
                .map(|session| session.view.session_id)
                != previous
            {
                self.reset_session_controls(cx);
            }
            cx.notify();
            return;
        }
        let confirmation = window.prompt(
            PromptLevel::Warning,
            "Discard the unsaved capture?",
            Some("Starting a new capture will replace packets that have not been saved."),
            &["Cancel", "Discard and Start"],
            cx,
        );
        let expected_session = self.active_session_id();
        cx.spawn_in(window, async move |this, cx| {
            if confirmation.await == Ok(1) {
                let _ = this.update_in(cx, |this, _, cx| {
                    if !this.check_dialog_session(expected_session) {
                        cx.notify();
                        return;
                    }
                    let previous = this
                        .live_session
                        .as_ref()
                        .map(|session| session.view.session_id);
                    this.start_capture();
                    if this
                        .live_session
                        .as_ref()
                        .map(|session| session.view.session_id)
                        != previous
                    {
                        this.reset_session_controls(cx);
                    }
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn select_packet_with_intent(&mut self, id: PacketId, extend: bool, toggle: bool) {
        self.inspector.reset();
        if let Some(session) = &mut self.live_session {
            session.view.select_with_intent(id, extend, toggle);
            session.view.follow_mode = FollowMode::PausedForInspection;
            let store = Arc::clone(&session.store);
            session.analysis.refresh_detail_cache(&store);
        } else if let Some(session) = &mut self.session {
            session.view.select_with_intent(id, extend, toggle);
            let store = Arc::clone(&session.store);
            session.analysis.refresh_detail_cache(&store);
        }
    }

    fn navigate_packet(&mut self, key: &str, extend: bool, page: usize) -> bool {
        let view = if let Some(session) = &mut self.live_session {
            &mut session.view
        } else if let Some(session) = &mut self.session {
            &mut session.view
        } else {
            return false;
        };
        let ids = view.visible_packet_ids.read();
        if ids.is_empty() {
            return false;
        }
        let current = view
            .selected_packet
            .and_then(|selected| packet_index(&ids, selected));
        let target = match key {
            "pageup" => current.map_or(ids.len() - 1, |i| i.saturating_sub(page)),
            "pagedown" => current.map_or(0, |i| (i + page).min(ids.len() - 1)),
            "home" => 0,
            "end" => ids.len() - 1,
            "up" => current.unwrap_or(ids.len()).saturating_sub(1),
            "down" => current.map_or(0, |index| (index + 1).min(ids.len() - 1)),
            _ => return false,
        };
        let id = ids[target];
        drop(ids);
        view.select_with_intent(id, extend, false);
        view.follow_mode = FollowMode::PausedForInspection;
        self.inspector.reset();
        self.refresh_selected_detail_cache();
        self.packet_scroll
            .scroll_to_item(target, ScrollStrategy::Nearest);
        true
    }

    fn pause_follow_mode(&mut self) {
        if let Some(session) = &mut self.live_session {
            session.view.follow_mode = FollowMode::PausedByUser;
        }
    }

    fn toggle_detail_node(&mut self, id: u64) {
        let analysis = if let Some(session) = &mut self.live_session {
            &mut session.analysis
        } else if let Some(session) = &mut self.session {
            &mut session.analysis
        } else {
            return;
        };
        let Some(label) = analysis
            .detail_cache
            .as_ref()
            .and_then(|(_, nodes)| detail_label(nodes, id))
            .map(str::to_owned)
        else {
            return;
        };
        if analysis.expanded_detail_types.remove(&label) {
            analysis.view.expanded_detail_nodes.remove(&id);
        } else {
            analysis.expanded_detail_types.insert(label);
            analysis.view.expanded_detail_nodes.insert(id);
        }
    }

    fn refresh_selected_detail_cache(&mut self) {
        if let Some(session) = &mut self.live_session {
            let store = Arc::clone(&session.store);
            session.analysis.refresh_detail_cache(&store);
        } else if let Some(session) = &mut self.session {
            let store = Arc::clone(&session.store);
            session.analysis.refresh_detail_cache(&store);
        }
    }

    fn select_detail_node(&mut self, id: u64) {
        let analysis = if let Some(session) = &mut self.live_session {
            &mut session.analysis
        } else if let Some(session) = &mut self.session {
            &mut session.analysis
        } else {
            return;
        };
        let range = analysis
            .detail_cache
            .as_ref()
            .and_then(|(_, nodes)| detail_range(nodes, id));
        analysis.view.selected_detail_node = Some(id);
        self.inspector.reveal(range.as_ref());
        analysis.view.highlighted_bytes = range;
    }

    fn show_analysis(&mut self, tab: AnalysisTab, window: &mut Window, cx: &mut Context<Self>) {
        self.set_utility_view(None);
        self.set_analysis_tab(tab);
        if tab == AnalysisTab::Packets && self.active_session_id().is_some() {
            self.control_focus["packets"].focus(window, cx);
        } else {
            self.workspace_focus.focus(window, cx);
        }
        cx.notify();
    }

    fn set_analysis_tab(&mut self, tab: AnalysisTab) {
        self.interface_selection_open = false;
        self.analysis_page = 0;
        if let Some(session) = &mut self.live_session {
            session.view.active_analysis_tab = tab;
        }
        if let Some(session) = &mut self.session {
            session.view.active_analysis_tab = tab;
        }
    }

    fn set_statistics_scope(&mut self, scope: StatisticsScope) {
        if let Some(session) = &mut self.live_session {
            session.view.statistics_scope = scope;
        }
        if let Some(session) = &mut self.session {
            session.view.statistics_scope = scope;
        }
    }
}

fn packet_index(ids: &VecDeque<PacketId>, id: PacketId) -> Option<usize> {
    ids.binary_search(&id)
        .ok()
        .or_else(|| ids.iter().position(|candidate| *candidate == id))
}

fn detail_range(nodes: &[PacketDetailNode], id: u64) -> Option<ByteRange> {
    nodes.iter().find_map(|node| {
        if node.id.0 == id {
            node.byte_range.clone()
        } else {
            detail_range(&node.children, id)
        }
    })
}

fn detail_label(nodes: &[PacketDetailNode], id: u64) -> Option<&str> {
    nodes.iter().find_map(|node| {
        if node.id.0 == id {
            Some(node.label.as_ref())
        } else {
            detail_label(&node.children, id)
        }
    })
}

fn resume_follow_mode(current: FollowMode, at_end: bool) -> FollowMode {
    match (current, at_end) {
        (FollowMode::PausedByUser, true) => FollowMode::FollowingTail,
        (mode, _) => mode,
    }
}

impl gpui::Focusable for NexrayRoot {
    fn focus_handle(&self, _cx: &gpui::App) -> gpui::FocusHandle {
        self.workspace_focus.clone()
    }
}
