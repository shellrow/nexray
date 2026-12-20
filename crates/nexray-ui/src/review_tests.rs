//! Regression coverage for UI and session state.

use super::analysis_views::{analysis_page_bounds, analysis_pager};
use super::file_actions::capture_destination_format;
use super::inspector::{clipboard_ascii, clipboard_hex};
use super::packet_list::{
    SearchDirection, packet_rows_from_records, packet_rows_with_time, set_import_time_mode,
};
#[cfg(unix)]
use super::recovery::remove_recovery_after_save;
use super::settings::load_settings_with_recovery;
use super::workspace::{fitted_bytes_per_row, fitted_columns};
use super::*;
use gpui::{Focusable as _, IntoElement, Render, TestAppContext};
use nexray_capture::CaptureError;
use nexray_core::{CaptureCounters, CaptureFileFormat, RetentionPolicy};
use nexray_file::CaptureFileError;
use nexray_filter::compile;
use std::fs;

struct MemorySettings;

impl SettingsService for MemorySettings {
    fn load_with_recovery(&self, _: Option<&Path>) -> (SettingsFile, Option<String>) {
        (SettingsFile::default(), None)
    }

    fn save(&self, _: &SettingsFile, _: &Path) -> Result<(), SettingsError> {
        Ok(())
    }
}

fn root(cx: &mut TestAppContext) -> Entity<NexrayRoot> {
    cx.update(guic::init);
    cx.new(|cx| {
        NexrayRoot::new_with_services(
            LaunchOptions::default(),
            AppServices {
                settings: Arc::new(MemorySettings),
                ..AppServices::default()
            },
            cx,
        )
    })
}

fn live_session() -> LiveSessionModel {
    LiveSessionModel {
        store: Arc::new(PacketStore::new(RetentionPolicy::MaxPackets(3))),
        flows: Arc::new(Mutex::new(FlowAggregator::new())),
        statistics: Arc::new(Mutex::new(
            StatisticsAggregator::new(1_000_000_000).expect("width"),
        )),
        handle: None,
        decode_worker: None,
        source: SessionSource::Live {
            interface: "test".to_owned(),
        },
        final_counters: CaptureCounters::default(),
        saved_generation: None,
        save_destination: None,
        recovery_path: None,
        recovery_warning: Arc::new(Mutex::new(None)),
        presented_generation: 0,
        analysis: SessionAnalysis::new(
            CaptureSessionViewState::new(CaptureSessionId::new(), Arc::from([])),
            Arc::new(RwLock::new(VecDeque::new())),
        ),
        capture_start: None,
        started_at: None,
        capture_elapsed: Duration::ZERO,
    }
}

#[gpui::test]
fn interface_selection_stops_workers_and_preserves_the_capture(cx: &mut TestAppContext) {
    let root = root(cx);
    root.update(cx, |root, cx| {
        let mut session = live_session();
        let id = session.view.session_id;
        session.view.active_analysis_tab = AnalysisTab::Conversations;
        session.view.display_filter_text = "tcp".to_owned();
        session.view.selected_packets.insert(PacketId(1));
        let store = Arc::clone(&session.store);
        session.decode_worker = Some(std::thread::spawn(move || {
            store.append(super::tests::synthetic_record(1));
        }));
        root.live_session = Some(session);
        root.show_interfaces(cx);
        assert!(root.interface_selection_open);
        let session = root.live_session.as_ref().expect("retained capture");
        assert!(session.decode_worker.is_none());
        assert!(!session.is_running());
        assert_eq!(session.store.len(), 1);
        assert_eq!(session.table_rows.read().len(), 1);
        assert!(session.is_dirty());
        root.return_to_capture(cx);
        assert!(!root.interface_selection_open);
        assert_eq!(root.active_session_id(), Some(id));
        let view = &root.live_session.as_ref().expect("retained capture").view;
        assert_eq!(view.active_analysis_tab, AnalysisTab::Conversations);
        assert_eq!(view.display_filter_text, "tcp");
        assert!(view.selected_packets.contains(&PacketId(1)));
    });
}

#[gpui::test]
fn cancelling_a_new_capture_from_interfaces_keeps_unsaved_packets(cx: &mut TestAppContext) {
    let root = root(cx);
    let (_, window_cx) =
        cx.add_window_view(|window, cx| guic::core::Root::new(root.clone(), window, cx));
    window_cx.update(|window, cx| {
        root.update(cx, |root, cx| {
            let session = live_session();
            session.store.append(super::tests::synthetic_record(1));
            root.live_session = Some(session);
            root.show_interfaces(cx);
            root.selected_interface = Some("another-interface".to_owned());
            root.request_toggle_capture(window, cx);
        });
    });
    cx.simulate_prompt_answer("Cancel");
    cx.executor().run_until_parked();
    root.update(cx, |root, _| {
        assert!(root.interface_selection_open);
        let session = root.live_session.as_ref().expect("retained capture");
        assert_eq!(session.store.len(), 1);
        assert_eq!(session.source.label(), "test");
        assert!(session.is_dirty());
    });
}

#[gpui::test]
fn opening_a_file_from_interfaces_returns_to_analysis(cx: &mut TestAppContext) {
    let root = root(cx);
    let (_, window_cx) =
        cx.add_window_view(|window, cx| guic::core::Root::new(root.clone(), window, cx));
    window_cx.update(|_, cx| {
        root.update(cx, |root, cx| {
            root.show_interfaces(cx);
            root.open_capture_path(
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../nexray-file/tests/fixtures/wireshark-multi.pcapng"),
                cx,
            );
        })
    });
    cx.background_executor.run_until_parked();
    cx.executor().run_until_parked();
    root.update(cx, |root, cx| {
        assert!(!root.interface_selection_open);
        let id = root.active_session_id();
        assert!(id.is_some());
        root.show_interfaces(cx);
        assert!(root.interface_selection_open);
        root.return_to_capture(cx);
        assert!(!root.interface_selection_open);
        assert_eq!(root.active_session_id(), id);
    });
}

#[gpui::test]
fn an_old_discard_confirmation_cannot_replace_a_new_session(cx: &mut TestAppContext) {
    let root = root(cx);
    let (_, window_cx) =
        cx.add_window_view(|window, cx| guic::core::Root::new(root.clone(), window, cx));
    let replacement_id = CaptureSessionId::new();
    window_cx.update(|window, cx| {
        root.update(cx, |root, cx| {
            let session = live_session();
            session.store.append(super::tests::synthetic_record(1));
            root.live_session = Some(session);
            root.request_open_capture_path(
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../nexray-file/tests/fixtures/wireshark-multi.pcapng"),
                window,
                cx,
            );
            let mut replacement = live_session();
            replacement.view.session_id = replacement_id;
            replacement.store.append(super::tests::synthetic_record(2));
            root.live_session = Some(replacement);
        });
    });
    cx.simulate_prompt_answer("Discard and Open");
    cx.background_executor.run_until_parked();
    cx.executor().run_until_parked();
    root.update(cx, |root, _| {
        assert_eq!(
            root.live_session
                .as_ref()
                .map(|session| session.view.session_id),
            Some(replacement_id)
        );
        assert!(root.load_operation.is_none());
    });
}

#[gpui::test]
fn file_selection_cannot_replace_a_session_started_while_the_dialog_was_open(
    cx: &mut TestAppContext,
) {
    let root = root(cx);
    let (_, window_cx) =
        cx.add_window_view(|window, cx| guic::core::Root::new(root.clone(), window, cx));
    window_cx.update(|window, cx| root.update(cx, |root, cx| root.choose_capture(window, cx)));
    cx.executor().run_until_parked();
    assert!(cx.did_prompt_for_paths());
    let replacement = live_session();
    let replacement_id = replacement.view.session_id;
    replacement.store.append(super::tests::synthetic_record(1));
    root.update(cx, |root, _| root.live_session = Some(replacement));
    cx.simulate_path_prompt_response(|_| {
        Some(vec![PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
            "../nexray-file/tests/fixtures/wireshark-multi.pcapng",
        )])
    });
    cx.background_executor.run_until_parked();
    cx.executor().run_until_parked();
    root.update(cx, |root, _| {
        assert_eq!(root.active_session_id(), Some(replacement_id));
        assert!(root.load_operation.is_none());
    });
}

#[gpui::test]
fn close_confirmation_does_not_close_during_a_new_file_operation(cx: &mut TestAppContext) {
    let root = root(cx);
    let (_, window_cx) =
        cx.add_window_view(|window, cx| guic::core::Root::new(root.clone(), window, cx));
    window_cx.update(|window, cx| {
        root.update(cx, |root, cx| {
            let session = live_session();
            session.store.append(super::tests::synthetic_record(1));
            root.live_session = Some(session);
            assert!(!root.request_window_close(window, cx));
            root.save_operation = Some(SaveOperation {
                cancellation: CancellationToken::default(),
                progress: Arc::new(Mutex::new(SaveProgress::default())),
                total_packets: 1,
            });
        })
    });
    window_cx.simulate_prompt_answer("Discard and Close");
    window_cx.executor().run_until_parked();
    window_cx.update(|_, cx| {
        root.update(cx, |root, _| {
            assert!(root.save_operation.is_some());
            assert!(root.live_session.as_ref().expect("session").is_dirty());
            assert!(!root.close_prompt_open);
        })
    });
}

#[gpui::test]
fn saving_recovery_through_an_alias_preserves_the_saved_file(cx: &mut TestAppContext) {
    let root = root(cx);
    let directory = tempfile::tempdir().expect("directory");
    let recovery = directory.path().join("recovered.pcapng");
    fs::create_dir(directory.path().join("sub")).expect("alias directory");
    fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../nexray-file/tests/fixtures/wireshark-multi.pcapng"),
        &recovery,
    )
    .expect("fixture");
    let mut session =
        SessionModel::open(&recovery, RetentionPolicy::default()).expect("open recovery");
    let expected = session.store.len();
    session.recovery_source = Some(recovery.clone());
    root.update(cx, |root, cx| {
        root.session = Some(session);
        root.save_capture_as(ExportScope::EntireSession, true, cx);
    });
    cx.simulate_new_path_selection(|_| Some(directory.path().join("sub/../recovered.pcapng")));
    cx.background_executor.run_until_parked();
    cx.executor().run_until_parked();
    assert_eq!(
        SessionModel::open(&recovery, RetentionPolicy::default())
            .expect("saved recovery must remain")
            .store
            .len(),
        expected
    );
}

#[test]
fn marking_a_stopped_live_session_saved_over_its_recovery_keeps_the_file() {
    let directory = tempfile::tempdir().expect("directory");
    let path = directory.path().join("recovery.pcapng");
    fs::write(&path, b"saved capture").expect("file");
    let mut session = live_session();
    session.store.append(super::tests::synthetic_record(1));
    session.recovery_path = Some(path.clone());
    let source = Arc::clone(&session.store);
    assert!(session.mark_saved(&source, source.metadata().generation, &path));
    drop(session);
    assert_eq!(fs::read(path).expect("saved file"), b"saved capture");
}

#[test]
fn saving_before_the_decode_worker_finishes_keeps_recovery() {
    let directory = tempfile::tempdir().expect("directory");
    let recovery = directory.path().join("recovery.pcapng");
    let destination = directory.path().join("saved.pcapng");
    fs::write(&recovery, b"recovery").expect("recovery file");
    fs::write(&destination, b"saved snapshot").expect("saved file");
    let mut session = live_session();
    session.store.append(super::tests::synthetic_record(1));
    session.recovery_path = Some(recovery.clone());
    let source = Arc::clone(&session.store);
    let worker_store = Arc::clone(&source);
    let (release, wait) = std::sync::mpsc::channel();
    session.decode_worker = Some(std::thread::spawn(move || {
        wait.recv().expect("release worker");
        worker_store.append(super::tests::synthetic_record(2));
    }));
    session.mark_saved(&source, source.metadata().generation, &destination);
    // Release before assertions so a failure cannot leave Drop waiting on the worker.
    release.send(()).expect("release");
    session.stop().expect("stop");
    assert!(session.is_dirty());
    assert!(
        recovery.exists(),
        "unsaved queued packets still need recovery"
    );
}

#[gpui::test]
fn export_cannot_replace_recovery_while_the_decode_worker_is_draining(cx: &mut TestAppContext) {
    let root = root(cx);
    let directory = tempfile::tempdir().expect("directory");
    let recovery = directory.path().join("recovery.pcapng");
    fs::write(&recovery, b"active recovery").expect("recovery file");
    let mut session = live_session();
    session.store.append(super::tests::synthetic_record(1));
    session.recovery_path = Some(recovery.clone());
    let (release, wait) = std::sync::mpsc::channel();
    session.decode_worker = Some(std::thread::spawn(move || {
        wait.recv().expect("release worker");
    }));
    root.update(cx, |root, cx| {
        root.live_session = Some(session);
        root.save_capture_as(ExportScope::EntireSession, true, cx);
    });
    cx.simulate_new_path_selection(|_| Some(recovery.clone()));
    cx.background_executor.run_until_parked();
    cx.executor().run_until_parked();
    release.send(()).expect("release");
    root.update(cx, |root, _| {
        assert!(root.save_operation.is_none());
        assert!(
            root.startup_error
                .as_ref()
                .is_some_and(|error| error.contains("active recovery"))
        );
    });
    assert_eq!(fs::read(recovery).expect("recovery"), b"active recovery");
}

#[cfg(unix)]
#[test]
fn recovery_cleanup_removes_the_link_without_deleting_its_target() {
    let directory = tempfile::tempdir().expect("directory");
    let source = directory.path().join("source.pcapng");
    let recovery = directory.path().join("recovery.pcapng");
    let destination = directory.path().join("saved.pcapng");
    fs::write(&source, b"source").expect("source");
    fs::write(&destination, b"saved").expect("destination");
    std::os::unix::fs::symlink(&source, &recovery).expect("link");
    remove_recovery_after_save(&recovery, &destination);
    assert!(!recovery.exists());
    assert_eq!(fs::read(source).expect("source remains"), b"source");
}

#[test]
fn live_status_detects_changes_without_new_retained_packets() {
    let mut session = live_session();
    let idle = session.presentation_status();
    assert!(idle == session.presentation_status());

    session.final_counters.packets_dropped_queue = 1;
    let dropped = session.presentation_status();
    assert!(idle != dropped);
    *session.recovery_warning.lock() = Some("Recovery storage is full".to_owned());
    assert!(dropped != session.presentation_status());

    session.final_counters.packets_received = 100;
    session.final_counters.bytes_received = 1_000;
    session.capture_elapsed = Duration::from_secs(1);
    let active = session.presentation_status();
    session.capture_elapsed = Duration::from_secs(2);
    let quiet = session.presentation_status();
    assert!(active != quiet);
    assert_eq!(quiet.rates, (50, 500));
    assert_eq!(session.store.metadata().generation, 0);
}

#[gpui::test]
fn clearing_live_filter_does_not_replay_packets_between_refreshes(cx: &mut TestAppContext) {
    let root = root(cx);
    root.update(cx, |root, cx| {
        let mut session = live_session();
        session.store.append(super::tests::synthetic_record(1));
        session.refresh(TimeDisplayMode::Relative);
        session.view.applied_filter = Some(compile("frame.len >= 0").expect("filter"));
        session.store.append(super::tests::synthetic_record(2));
        root.live_session = Some(session);
        root.clear_display_filter(cx);
    });
    cx.background_executor.run_until_parked();
    cx.executor().run_until_parked();
    root.update(cx, |root, _| {
        let session = root.live_session.as_mut().expect("session");
        session.refresh(TimeDisplayMode::Relative);
        let ids = session
            .view
            .visible_packet_ids
            .read()
            .iter()
            .copied()
            .collect::<Vec<_>>();
        assert_eq!(ids, vec![PacketId(1), PacketId(2)]);
        assert_eq!(session.table_rows.read().len(), 2);
    });
}

#[test]
fn filtering_reconciles_selection_and_a_missing_range_anchor() {
    let store = PacketStore::new(RetentionPolicy::Unlimited);
    for id in 1..=3 {
        store.append(super::tests::synthetic_record(id));
    }
    let mut view =
        CaptureSessionViewState::new(CaptureSessionId::new(), store.snapshot().packet_ids());
    view.select(PacketId(1));
    view.highlighted_bytes = Some(ByteRange {
        offset: 0,
        length: 1,
    });
    view.apply_filter("frame.number >= 2", &store)
        .expect("filter");
    assert!(view.selected_packet.is_none());
    assert!(view.selected_packets.is_empty());
    assert!(view.highlighted_bytes.is_none());
    view.selection_anchor = Some(PacketId(1));
    view.select_with_intent(PacketId(3), true, false);
    assert_eq!(view.selected_packet, Some(PacketId(3)));
    assert_eq!(view.selected_packets, BTreeSet::from([PacketId(3)]));
}

#[test]
fn rebuilding_live_time_mode_keeps_generation_and_capture_origin() {
    let mut session = live_session();
    session.store.append(super::tests::synthetic_record(1));
    session.refresh(TimeDisplayMode::Relative);
    for id in 2..=5 {
        session.store.append(super::tests::synthetic_record(id));
    }
    session.refresh_presentation(TimeDisplayMode::Relative);
    session.refresh(TimeDisplayMode::Relative);
    assert_eq!(session.table_rows.read().len(), 3);
    assert_eq!(session.table_rows.read()[0].cells[1], "0.002000");
    session.store.append(super::tests::synthetic_record(6));
    session.refresh(TimeDisplayMode::Relative);
    assert_eq!(
        session.table_rows.read().back().expect("row").cells[1],
        "0.005000"
    );
    assert_eq!(session.table_rows.read().len(), 3);
}

#[gpui::test]
fn completed_filter_removes_hidden_export_selection(cx: &mut TestAppContext) {
    let root = root(cx);
    root.update(cx, |root, _| {
        let mut session = live_session();
        session.store.append(super::tests::synthetic_record(1));
        session.refresh(TimeDisplayMode::Relative);
        session.view.select(PacketId(1));
        let result = FilterResult {
            capture_start: 0,
            time_mode: TimeDisplayMode::Relative,
            session_id: session.view.session_id,
            source: "frame.number == 99".to_owned(),
            compiled: compile("frame.number == 99").expect("filter"),
            generation: session.presented_generation,
            visible_packet_ids: VecDeque::new(),
            table_rows: VecDeque::new(),
            statistics: StatisticsAggregator::new(1_000_000_000).expect("width"),
            flows: FlowAggregator::new(),
        };
        root.live_session = Some(session);
        assert!(root.install_filter_result(result));
        assert_eq!(
            root.export_source(ExportScope::SelectedPackets)
                .expect("source")
                .packet_count,
            0
        );
        assert!(
            root.live_session
                .as_ref()
                .expect("session")
                .view
                .selected_packet
                .is_none()
        );
    });
}

#[gpui::test]
fn session_controls_reset_without_overwriting_operation_status(cx: &mut TestAppContext) {
    let root = root(cx);
    root.update(cx, |root, cx| {
        root.replace_display_filter_input("tcp".to_owned(), cx);
        root.packet_search_input =
            cx.new(|cx| TextInput::search("packet-summary-search", cx).value("old query"));
        root.filter_error = Some("old error".to_owned());
        root.recent_filter_expanded = true;
        root.time_display_expanded = true;
        root.status_message = "Opened 2 packets".to_owned();
        root.reset_session_controls(cx);
        assert_eq!(root.display_filter_input.read(cx).current_value(), "");
        assert_eq!(root.packet_search_input.read(cx).current_value(), "");
        assert!(root.filter_error.is_none());
        assert!(!root.recent_filter_expanded && !root.time_display_expanded);
        assert_eq!(root.status_message, "Opened 2 packets");
    });
}

#[test]
fn toggling_a_selected_packet_keeps_remaining_inspector_target() {
    let mut view = CaptureSessionViewState::new(
        CaptureSessionId::new(),
        Arc::from([PacketId(1), PacketId(2)]),
    );
    view.select(PacketId(1));
    view.select_with_intent(PacketId(2), false, true);
    view.select_with_intent(PacketId(2), false, true);
    assert_eq!(view.selected_packet, Some(PacketId(1)));
    assert_eq!(view.selection_anchor, Some(PacketId(1)));
}

#[test]
fn save_destinations_require_explicit_supported_extensions() {
    assert_eq!(
        capture_destination_format(Path::new("capture.PCAP")),
        Ok(CaptureFileFormat::Pcap)
    );
    assert_eq!(
        capture_destination_format(Path::new("capture.pcapng")),
        Ok(CaptureFileFormat::PcapNg)
    );
    for name in ["capture", "capture.txt", "capture.pcapng.tmp"] {
        assert!(capture_destination_format(Path::new(name)).is_err());
    }
}

#[test]
fn settings_reject_unusable_values_and_preserve_existing_destination() {
    let directory = tempfile::tempdir().expect("directory");
    let path = directory.path().join("settings.json");
    SettingsFile::default().save(&path).expect("valid settings");
    let original = fs::read(&path).expect("read");
    for schema_version in [2, u32::MAX] {
        let settings = SettingsFile {
            schema_version,
            ..SettingsFile::default()
        };
        assert!(settings.save(&path).is_err());
        assert_eq!(fs::read(&path).expect("preserved"), original);
    }
    let mutations: &[fn(&mut AppSettings)] = &[
        |s| s.snapshot_length = 0,
        |s| s.retention = RetentionPolicy::MaxPackets(0),
        |s| s.retention = RetentionPolicy::MaxBytes(u64::MAX),
        |s| s.hex_bytes_per_row = 0,
        |s| s.inspector_height_percent = 100,
        |s| s.packet_columns.order[0] = PacketColumn::Info,
        |s| s.packet_columns.visible = [false; 7],
        |s| s.packet_columns.source = u16::MAX,
        |s| s.recent_filters = vec!["tcp".into(); 21],
        |s| {
            s.window = Some(WindowPlacement {
                x: 0,
                y: 0,
                width: u32::MAX,
                height: 600,
            })
        },
    ];
    for mutate in mutations {
        let mut settings = SettingsFile::default();
        mutate(&mut settings.settings);
        assert!(settings.save(&path).is_err());
        assert_eq!(fs::read(&path).expect("preserved"), original);
        let invalid = directory.path().join("invalid.json");
        fs::write(&invalid, serde_json::to_vec(&settings).expect("JSON")).expect("write");
        assert!(SettingsFile::load(&invalid).is_err());
    }
}

#[test]
fn native_appearance_handles_vibrant_variants() {
    assert!(system_is_dark(gpui::WindowAppearance::Dark));
    assert!(system_is_dark(gpui::WindowAppearance::VibrantDark));
    assert!(!system_is_dark(gpui::WindowAppearance::Light));
    assert!(!system_is_dark(gpui::WindowAppearance::VibrantLight));
}

#[test]
fn inspecting_tail_does_not_resume_follow_and_pages_remain_bounded() {
    assert_eq!(
        resume_follow_mode(FollowMode::PausedForInspection, true),
        FollowMode::PausedForInspection
    );
    assert_eq!(analysis_page_bounds(0, usize::MAX), (0, 0));
    assert_eq!(analysis_page_bounds(401, usize::MAX), (2, 400));
    assert_eq!(analysis_page_bounds(400, 2), (1, 200));
}

#[gpui::test]
fn cancelled_and_superseded_scans_cannot_change_presentation(cx: &mut TestAppContext) {
    let root = root(cx);
    root.update(cx, |root, cx| {
        let mut session = live_session();
        session.store.append(super::tests::synthetic_record(1));
        session.store.append(super::tests::synthetic_record(2));
        session.refresh(TimeDisplayMode::Relative);
        root.live_session = Some(session);
        root.start_presentation_scan("frame.number == 99".into(), TimeDisplayMode::Utc, cx);
        root.cancel_filter();
    });
    cx.background_executor.run_until_parked();
    cx.executor().run_until_parked();
    root.update(cx, |root, cx| {
        assert_eq!(
            root.settings_file.settings.time_display_mode,
            TimeDisplayMode::Relative
        );
        assert_eq!(
            root.live_session
                .as_ref()
                .expect("session")
                .table_rows
                .read()
                .len(),
            2
        );
        root.start_presentation_scan("frame.number == 99".into(), TimeDisplayMode::Utc, cx);
        root.start_presentation_scan("frame.number == 2".into(), TimeDisplayMode::Delta, cx);
    });
    cx.background_executor.run_until_parked();
    cx.executor().run_until_parked();
    root.update(cx, |root, _| {
        assert_eq!(
            root.settings_file.settings.time_display_mode,
            TimeDisplayMode::Delta
        );
        let session = root.live_session.as_ref().expect("session");
        assert_eq!(session.table_rows.read().len(), 1);
        assert_eq!(session.table_rows.read()[0].id, PacketId(2));
    });
}

struct NonPromiscuousSettings;

impl SettingsService for NonPromiscuousSettings {
    fn load_with_recovery(&self, _: Option<&Path>) -> (SettingsFile, Option<String>) {
        let mut settings = SettingsFile::default();
        settings.settings.promiscuous = false;
        (settings, None)
    }

    fn save(&self, _: &SettingsFile, _: &Path) -> Result<(), SettingsError> {
        Ok(())
    }
}

#[gpui::test]
fn startup_preserves_disabled_promiscuous_preference(cx: &mut TestAppContext) {
    cx.update(guic::init);
    let root = cx.new(|cx| {
        NexrayRoot::new_with_services(
            LaunchOptions::default(),
            AppServices {
                settings: Arc::new(NonPromiscuousSettings),
                ..AppServices::default()
            },
            cx,
        )
    });
    root.update(cx, |root, _| {
        assert!(!root.capture_promiscuous);
        assert!(!root.settings_file.settings.promiscuous);
    });
}

#[test]
fn stop_reports_decode_worker_panics_and_preserves_recovery() {
    let directory = tempfile::tempdir().expect("directory");
    let recovery = directory.path().join("recovery.pcapng");
    fs::write(&recovery, b"recovery").expect("fixture");
    let mut session = live_session();
    session.recovery_path = Some(recovery.clone());
    session.decode_worker = Some(std::thread::spawn(|| panic!("synthetic decode failure")));
    assert!(matches!(session.stop(), Err(CaptureError::WorkerPanicked)));
    assert!(recovery.exists());
    drop(session);
    assert!(recovery.exists());
}

#[test]
fn clipboard_encodings_preserve_bytes_and_field_boundaries() {
    let bytes = [0, 0x1f, b' ', b'A', 0x7e, 0x7f, 0xff];
    assert_eq!(clipboard_hex(&bytes), "00 1f 20 41 7e 7f ff");
    assert_eq!(clipboard_ascii(&bytes), ".. A~..");
    assert_eq!(clipboard_hex(&bytes[2..4]), "20 41");
    assert_eq!(clipboard_hex(&[]), "");
    assert_eq!(clipboard_ascii(&[]), "");
}

fn input_window(cx: &mut TestAppContext) -> (Entity<NexrayRoot>, &mut gpui::VisualTestContext) {
    let root = root(cx);
    root.update(cx, |root, _| root.live_session = Some(live_session()));
    let (_, cx) = cx.add_window_view(|window, cx| guic::core::Root::new(root.clone(), window, cx));
    (root, cx)
}

#[gpui::test]
fn filter_and_search_use_guic_editing_and_keep_focus_on_reset(cx: &mut TestAppContext) {
    use gpui::EntityInputHandler as _;

    let (root, cx) = input_window(cx);
    let inputs = root.read_with(cx, |root, _| {
        [
            root.display_filter_input.clone(),
            root.packet_search_input.clone(),
        ]
    });
    let modifier = if cfg!(target_os = "macos") {
        "cmd"
    } else {
        "ctrl"
    };
    let text = "tcp and \u{65e5}\u{672c}\u{8a9e}\u{1f642}";
    for (index, input) in inputs.into_iter().enumerate() {
        let focus = input.read_with(cx, |input, cx| input.focus_handle(cx));
        cx.update(|window, cx| {
            window.activate_window();
            focus.focus(window, cx);
            input.update(cx, |input, cx| input.set_value(text, cx));
        });
        for key in ["a", "c", "x"] {
            cx.simulate_keystrokes(&format!("{modifier}-{key}"));
        }
        input.read_with(cx, |input, cx| {
            assert_eq!(input.current_value(), "");
            assert_eq!(
                cx.read_from_clipboard()
                    .and_then(|item| item.text())
                    .as_deref(),
                Some(text)
            );
        });
        cx.simulate_keystrokes(&format!("{modifier}-z"));
        assert_eq!(
            input.read_with(cx, |input, _| input.current_value().to_owned()),
            text
        );
        cx.simulate_keystrokes(&format!("{modifier}-shift-z"));
        assert_eq!(
            input.read_with(cx, |input, _| input.current_value().to_owned()),
            ""
        );
        cx.simulate_keystrokes(&format!("{modifier}-v"));
        // GUIC drains asynchronous clipboard operations on display-link frames.
        cx.run_until_parked();
        cx.update(|window, cx| {
            window.simulate_next_frame(cx);
            window.draw(cx).clear(cx);
        });
        cx.run_until_parked();
        assert!(!input.read_with(cx, |input, _| input.is_composing()));
        assert_eq!(
            input.read_with(cx, |input, _| input.current_value().to_owned()),
            text
        );
        for (key, offset) in [("home", 0), ("end", text.encode_utf16().count())] {
            cx.simulate_keystrokes(key);
            cx.update(|window, cx| {
                input.update(cx, |input, cx| {
                    assert_eq!(
                        input
                            .selected_text_range(false, window, cx)
                            .expect("selection")
                            .range,
                        offset..offset,
                        "{key}: value={}, focused={}, composing={}",
                        input.current_value(),
                        input.focus_handle(cx).is_focused(window),
                        input.is_composing()
                    );
                })
            });
        }
        #[cfg(target_os = "macos")]
        for (key, offset) in [("cmd-left", 0), ("cmd-right", text.encode_utf16().count())] {
            cx.simulate_keystrokes(key);
            cx.update(|window, cx| {
                input.update(cx, |input, cx| {
                    assert_eq!(
                        input
                            .selected_text_range(false, window, cx)
                            .expect("selection")
                            .range,
                        offset..offset,
                        "{key}: value={}, focused={}, composing={}",
                        input.current_value(),
                        input.focus_handle(cx).is_focused(window),
                        input.is_composing()
                    );
                })
            });
        }
        root.update(cx, |root, cx| {
            if index == 0 {
                root.clear_display_filter(cx);
                assert_eq!(root.display_filter_input, input);
            } else {
                root.clear_packet_search(cx);
                assert_eq!(root.packet_search_input, input);
            }
        });
        cx.run_until_parked();
        cx.update(|window, cx| {
            assert!(focus.is_focused(window));
            assert_eq!(input.read(cx).current_value(), "");
        });
        cx.simulate_keystrokes(&format!("{modifier}-z"));
        assert_eq!(
            input.read_with(cx, |input, _| input.current_value().to_owned()),
            ""
        );
    }
}

#[gpui::test]
fn input_composition_does_not_submit_or_clear_filter_and_search(cx: &mut TestAppContext) {
    use gpui::EntityInputHandler as _;

    let (root, cx) = input_window(cx);
    let inputs = root.read_with(cx, |root, _| {
        [
            root.display_filter_input.clone(),
            root.packet_search_input.clone(),
        ]
    });
    for input in inputs {
        let status = root.read_with(cx, |root, _| root.status_message.clone());
        cx.update(|window, cx| {
            input.read(cx).focus_handle(cx).focus(window, cx);
            input.update(cx, |input, cx| {
                input.set_value("\u{1f642}", cx);
                input.replace_and_mark_text_in_range(
                    None,
                    "\u{65e5}\u{672c}",
                    Some(2..2),
                    window,
                    cx,
                );
                assert_eq!(
                    input
                        .selected_text_range(false, window, cx)
                        .expect("selection")
                        .range,
                    4..4
                );
            });
        });
        for key in ["enter", "escape"] {
            // Native IMEs consume composition keys before character insertion.
            // Exercise the application's key handlers without simulating that insertion.
            cx.simulate_event(gpui::KeyDownEvent {
                keystroke: gpui::Keystroke::parse(key).expect("composition key"),
                is_held: false,
                prefer_character_input: false,
            });
            input.read_with(cx, |input, _| {
                assert!(
                    input.is_composing(),
                    "{key}: value={}",
                    input.current_value()
                );
                assert_eq!(input.current_value(), "\u{1f642}\u{65e5}\u{672c}");
            });
            root.read_with(cx, |root, _| {
                assert_eq!(root.status_message, status);
                assert!(root.filter_error.is_none());
                assert!(root.filter_operation.is_none());
            });
        }
        cx.update(|window, cx| {
            input.update(cx, |input, cx| {
                input.unmark_text(window, cx);
                assert!(!input.is_composing());
            })
        });
    }
}

#[gpui::test]
fn filter_and_search_submit_after_composition_and_restore_focus(cx: &mut TestAppContext) {
    use gpui::EntityInputHandler as _;

    let (root, cx) = input_window(cx);
    let (filter, search) = root.read_with(cx, |root, _| {
        (
            root.display_filter_input.clone(),
            root.packet_search_input.clone(),
        )
    });
    cx.update(|window, cx| {
        filter.read(cx).focus_handle(cx).focus(window, cx);
        filter.update(cx, |input, cx| {
            input.replace_and_mark_text_in_range(None, "not_a_field", Some(11..11), window, cx);
            input.unmark_text(window, cx);
        });
    });
    cx.simulate_keystrokes("enter");
    assert!(root.read_with(cx, |root, _| root.filter_error.is_some()));
    cx.simulate_keystrokes("escape");
    cx.update(|window, cx| {
        assert!(filter.read(cx).focus_handle(cx).is_focused(window));
        assert_eq!(filter.read(cx).current_value(), "");
        search.read(cx).focus_handle(cx).focus(window, cx);
        search.update(cx, |input, cx| input.set_value("no match", cx));
    });
    cx.simulate_keystrokes("enter");
    assert!(root.read_with(cx, |root, _| {
        root.status_message.starts_with("No packet summaries match")
    }));
    cx.simulate_keystrokes("escape");
    cx.update(|window, cx| {
        assert!(search.read(cx).focus_handle(cx).is_focused(window));
        assert_eq!(search.read(cx).current_value(), "");
    });
}

#[gpui::test]
fn analysis_paginator_jumps_to_a_page_and_clamps_after_retention(cx: &mut TestAppContext) {
    use gpui::Modifiers;

    struct Pager(Entity<NexrayRoot>, usize);
    impl Render for Pager {
        fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
            let page = self.0.read(cx).analysis_page;
            analysis_pager(self.1, page, self.0.downgrade())
        }
    }
    let root = root(cx);
    let (pager, cx) = cx.add_window_view(|_, cx| {
        let subscription = cx.observe(&root, |_, _, cx| cx.notify());
        subscription.detach();
        Pager(root.clone(), 401)
    });
    let page = cx
        .debug_bounds("guic-paginator-analysis-pages-page-2")
        .expect("third page");
    cx.simulate_click(page.center(), Modifiers::none());
    assert_eq!(root.read_with(cx, |root, _| root.analysis_page), 2);
    assert_eq!(analysis_page_bounds(401, 2), (2, 400));
    pager.update(cx, |pager, cx| {
        pager.1 = 1;
        cx.notify();
    });
    let first = cx
        .debug_bounds("guic-paginator-analysis-pages-page-0")
        .expect("remaining page");
    assert!(
        cx.debug_bounds("guic-paginator-analysis-pages-page-2")
            .is_none()
    );
    cx.simulate_click(first.center(), Modifiers::none());
    assert_eq!(
        analysis_page_bounds(1, root.read_with(cx, |root, _| root.analysis_page)),
        (0, 0)
    );
    pager.update(cx, |pager, cx| {
        pager.1 = 0;
        cx.notify();
    });
    assert!(
        cx.debug_bounds("guic-paginator-analysis-pages-page-0")
            .is_some()
    );
    assert_eq!(analysis_page_bounds(0, 2), (0, 0));
}

#[gpui::test]
fn pending_decode_requires_confirmation_even_before_first_append(cx: &mut TestAppContext) {
    let root = root(cx);
    let (_, window_cx) =
        cx.add_window_view(|window, cx| guic::core::Root::new(root.clone(), window, cx));
    window_cx.update(|window, cx| {
        root.update(cx, |root, cx| {
            let mut session = live_session();
            session.decode_worker = Some(std::thread::spawn(|| {}));
            root.live_session = Some(session);
            assert!(!root.request_window_close(window, cx));
            assert!(root.close_prompt_open);
        });
    });
    cx.simulate_prompt_answer("Cancel");
    cx.executor().run_until_parked();
    root.update(cx, |root, _| assert!(root.live_session.is_some()));
}

#[gpui::test]
fn stale_save_dialog_cannot_overwrite_another_session(cx: &mut TestAppContext) {
    let root = root(cx);
    let directory = tempfile::tempdir().expect("directory");
    let destination = directory.path().join("existing.pcapng");
    fs::write(&destination, b"original").expect("fixture");
    root.update(cx, |root, cx| {
        let session = live_session();
        session.store.append(super::tests::synthetic_record(1));
        root.live_session = Some(session);
        root.save_capture_as(ExportScope::EntireSession, true, cx);
        root.live_session = Some(live_session());
    });
    cx.simulate_new_path_selection(|_| Some(destination.clone()));
    cx.background_executor.run_until_parked();
    cx.executor().run_until_parked();
    assert_eq!(fs::read(destination).expect("destination"), b"original");
}

#[gpui::test]
fn saving_recovered_prefix_preserves_incomplete_original(cx: &mut TestAppContext) {
    let root = root(cx);
    let directory = tempfile::tempdir().expect("directory");
    let recovery = directory.path().join("interrupted.pcapng");
    let saved = directory.path().join("complete.pcapng");
    let mut bytes =
        include_bytes!("../../nexray-file/tests/fixtures/wireshark-multi.pcapng").to_vec();
    bytes.pop();
    fs::write(&recovery, &bytes).expect("fixture");
    root.update(cx, |root, cx| {
        root.recovery_files = vec![recovery.clone()];
        root.recover_latest_capture(cx);
    });
    cx.background_executor.run_until_parked();
    cx.executor().run_until_parked();
    root.update(cx, |root, cx| {
        assert!(root.session.as_ref().expect("recovered").recovery_truncated);
        root.save_capture(ExportScope::EntireSession, cx);
    });
    cx.simulate_new_path_selection(|_| Some(saved.clone()));
    cx.background_executor.run_until_parked();
    cx.executor().run_until_parked();
    assert_eq!(
        SessionModel::open(&saved, RetentionPolicy::default())
            .expect("saved prefix")
            .store
            .len(),
        1
    );
    assert_eq!(fs::read(recovery).expect("original"), bytes);
}

#[test]
fn future_settings_are_left_in_place() {
    let directory = tempfile::tempdir().expect("directory");
    let path = directory.path().join("settings.json");
    let bytes = br#"{"schema_version":2,"future":true}"#;
    fs::write(&path, bytes).expect("settings");
    let (_, warning) = load_settings_with_recovery(Some(&path));
    assert!(warning.is_some());
    assert_eq!(fs::read(path).expect("original"), bytes);
}

#[gpui::test]
fn invalid_filter_supersedes_a_pending_scan(cx: &mut TestAppContext) {
    let root = root(cx);
    root.update(cx, |root, cx| {
        let mut session = live_session();
        session.store.append(super::tests::synthetic_record(1));
        session.refresh(TimeDisplayMode::Relative);
        root.live_session = Some(session);
        root.start_presentation_scan("frame.number == 2".into(), TimeDisplayMode::Utc, cx);
        root.start_presentation_scan("tcp &&".into(), TimeDisplayMode::Utc, cx);
    });
    cx.background_executor.run_until_parked();
    cx.executor().run_until_parked();
    root.update(cx, |root, _| {
        assert!(root.filter_error.is_some());
        let session = root.live_session.as_ref().expect("session");
        assert!(session.view.applied_filter.is_none());
        assert_eq!(session.table_rows.read().len(), 1);
    });
}

#[gpui::test]
fn filtering_an_empty_capture_keeps_the_first_packet_as_time_origin(cx: &mut TestAppContext) {
    let root = root(cx);
    root.update(cx, |root, cx| {
        root.live_session = Some(live_session());
        root.start_presentation_scan("frame.len > 0".into(), TimeDisplayMode::Relative, cx);
    });
    cx.background_executor.run_until_parked();
    cx.executor().run_until_parked();
    root.update(cx, |root, _| {
        let session = root.live_session.as_mut().expect("session");
        session.store.append(super::tests::synthetic_record(1));
        session.refresh(TimeDisplayMode::Relative);
        assert_eq!(session.table_rows.read()[0].cells[1], "0.000000");
    });
}

#[test]
fn imported_times_match_live_projection_and_respect_cancellation() {
    let records = [
        super::tests::synthetic_record(1),
        super::tests::synthetic_record(2),
    ];
    for mode in [
        TimeDisplayMode::Delta,
        TimeDisplayMode::Utc,
        TimeDisplayMode::Local,
    ] {
        let rows = RwLock::new(packet_rows_from_records(&records));
        let cancellation = CancellationToken::default();
        set_import_time_mode(&rows, mode, &cancellation).expect("times");
        let expected = packet_rows_with_time(&records, 0, mode);
        for (row, expected) in rows.read().iter().zip(expected) {
            assert_eq!(row.cells, expected.cells);
        }
        cancellation.cancel();
        assert!(matches!(
            set_import_time_mode(&rows, mode, &cancellation),
            Err(CaptureFileError::Cancelled)
        ));
    }
}

#[test]
fn documented_filters_match_the_sample_capture() {
    let session = SessionModel::open(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/samples/example.pcap"),
        RetentionPolicy::default(),
    )
    .expect("bundled sample");
    let snapshot = session.store.snapshot();
    assert_eq!(snapshot.records.len(), 636);
    assert_eq!(session.flows.len(), 70);
    let stats = session.statistics.snapshot();
    assert_eq!(stats.total_packets, 636);
    assert_eq!(stats.total_bytes, 69_986);

    // Independently checked against TShark using its equivalent field names.
    for (source, expected) in [
        ("tcp.dst_port == 80", 160),
        ("udp && frame.len > 80", 282),
        (r#"dns && dns.qname == "api.example.com""#, 22),
    ] {
        let filter = compile(source).expect("documented filter");
        assert_eq!(
            snapshot
                .records
                .iter()
                .filter(|packet| filter.matches(packet))
                .count(),
            expected,
            "{source}"
        );
    }
}

#[gpui::test]
fn summary_search_reveals_the_packet_from_another_tab(cx: &mut TestAppContext) {
    let root = root(cx);
    root.update(cx, |root, cx| {
        root.session = Some(
            SessionModel::open(
                &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/samples/example.pcap"),
                RetentionPolicy::default(),
            )
            .expect("sample"),
        );
        root.set_analysis_tab(AnalysisTab::Statistics);
        root.packet_search_input
            .update(cx, |input, cx| input.set_value("example", cx));
        root.find_packet_summary(SearchDirection::Next, cx);
        let session = root.session.as_ref().expect("session");
        assert!(session.view.selected_packet.is_some());
        assert_eq!(session.view.active_analysis_tab, AnalysisTab::Packets);
    });
}

#[gpui::test]
fn inspector_tracks_keyboard_pages_and_byte_selection(cx: &mut TestAppContext) {
    let root = root(cx);
    root.update(cx, |root, cx| {
        root.session = Some(
            SessionModel::open(
                &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/samples/example.pcap"),
                RetentionPolicy::default(),
            )
            .expect("sample"),
        );
        root.reset_session_controls(cx);
        assert_eq!(
            root.session
                .as_ref()
                .expect("file session")
                .view
                .selected_packet,
            Some(PacketId(1))
        );
    });
    let (_, cx) = cx.add_window_view(|window, cx| guic::core::Root::new(root.clone(), window, cx));
    cx.simulate_resize(gpui::size(px(900.0), px(600.0)));
    cx.update(|window, cx| {
        window.draw(cx).clear(cx);
        root.read(cx).control_focus["packets"]
            .clone()
            .focus(window, cx);
    });
    let table = cx.debug_bounds("packet-table").expect("table");
    let footer = cx.debug_bounds("operation-status").expect("status");
    let tree = cx.debug_bounds("packet-details").expect("details");
    assert!(table.bottom() <= tree.top() && tree.bottom() <= footer.top());
    assert!(footer.bottom() <= px(600.0));
    cx.simulate_keystrokes("pagedown");
    root.read_with(cx, |root, _| {
        let view = &root.session.as_ref().expect("file session").view;
        assert!(view.selected_packet.expect("selected packet").0 > 2);
    });
    cx.simulate_keystrokes("home down down");
    root.update(cx, |root, cx| {
        assert_eq!(root.inspector.columns, 8);
        root.inspect_byte(0);
        let session = root.session.as_ref().expect("file session");
        assert_eq!(session.view.selected_packet, Some(PacketId(3)));
        assert_eq!(
            session.view.highlighted_bytes,
            Some(ByteRange {
                offset: 0,
                length: 6
            })
        );
        assert!(session.expanded_detail_types.contains("Ethernet II"));
        root.inspect_byte(6);
        assert_eq!(
            root.session
                .as_ref()
                .expect("file session")
                .view
                .highlighted_bytes,
            Some(ByteRange {
                offset: 6,
                length: 6
            })
        );
        root.inspect_byte(usize::MAX);
        assert_eq!(
            root.session
                .as_ref()
                .expect("file session")
                .view
                .highlighted_bytes,
            Some(ByteRange {
                offset: 6,
                length: 6
            })
        );
        cx.notify();
    });
    cx.simulate_resize(gpui::size(px(1280.0), px(820.0)));
    cx.simulate_keystrokes("shift-down");
    root.read_with(cx, |root, _| {
        let session = root.session.as_ref().expect("file session");
        assert_eq!(root.inspector.columns, 16);
        assert_eq!(session.view.selected_packets.len(), 2);
        assert!(session.view.highlighted_bytes.is_none());
        assert!(session.view.expanded_detail_nodes.is_empty());
        assert!(session.expanded_detail_types.contains("Ethernet II"));
    });
}

#[gpui::test]
fn menu_dialogs_are_centered_over_the_workspace(cx: &mut TestAppContext) {
    let root = root(cx);
    root.update(cx, |root, _| root.live_session = Some(live_session()));
    let (_, cx) = cx.add_window_view(|window, cx| guic::core::Root::new(root.clone(), window, cx));
    cx.update(|window, cx| root.focus_handle(cx).focus(window, cx));
    for (width, height) in [(900.0, 600.0), (1440.0, 960.0)] {
        cx.simulate_resize(gpui::size(px(width), px(height)));
        cx.update(|window, cx| window.draw(cx).clear(cx));
        let table = cx.debug_bounds("packet-table").expect("packet table");
        for (view, expected_width) in [
            (UtilityView::About, 480.0),
            (UtilityView::Settings, 640.0),
            (UtilityView::Diagnostics, 680.0),
            (UtilityView::FilterHelp, 840.0),
        ] {
            match view {
                UtilityView::About => cx.dispatch_action(ShowAbout),
                UtilityView::Settings => cx.dispatch_action(ShowSettings),
                UtilityView::Diagnostics => cx.dispatch_action(ShowDiagnostics),
                UtilityView::FilterHelp => cx.dispatch_action(ShowFilterHelp),
            }
            assert_eq!(cx.debug_bounds("packet-table"), Some(table));
            let dialog = cx.debug_bounds("utility-dialog").expect("dialog");
            let close = cx.debug_bounds("guic-button-Close").expect("close button");
            assert!(dialog.contains(&close.center()));
            assert!(dialog.left() >= px(16.0) && dialog.top() >= px(16.0));
            assert!((dialog.center().x - px(width / 2.0)).abs() <= px(1.0));
            assert!((dialog.center().y - px(height / 2.0)).abs() <= px(1.0));
            assert_eq!(dialog.size.width, px(expected_width));
            if view == UtilityView::FilterHelp {
                let first = cx
                    .debug_bounds("guic-data-table-row-frame.number")
                    .expect("first field");
                assert!(dialog.contains(&first.center()));
                cx.simulate_event(gpui::ScrollWheelEvent {
                    position: first.center(),
                    delta: gpui::ScrollDelta::Pixels(gpui::point(px(0.0), px(-120.0))),
                    ..Default::default()
                });
                let moved = cx
                    .debug_bounds("guic-data-table-row-frame.number")
                    .expect("scrolled field");
                assert!(moved.top() < first.top());
                assert_eq!(cx.debug_bounds("guic-button-Close"), Some(close));
            }
            if view == UtilityView::About {
                cx.simulate_click(close.center(), gpui::Modifiers::none());
            } else {
                cx.simulate_keystrokes("escape");
            }
            assert!(cx.debug_bounds("utility-dialog").is_none());
        }
    }
}

#[gpui::test]
fn settings_dialog_owns_its_controls_over_the_interface_picker(cx: &mut TestAppContext) {
    let root = root(cx);
    let (_, cx) = cx.add_window_view(|window, cx| guic::core::Root::new(root.clone(), window, cx));
    cx.simulate_resize(gpui::size(px(900.0), px(600.0)));
    cx.update(|window, cx| root.focus_handle(cx).focus(window, cx));
    cx.dispatch_action(ShowSettings);
    let dialog = cx.debug_bounds("utility-dialog").expect("dialog");
    cx.simulate_keystrokes("tab enter");
    assert!(
        cx.debug_bounds("guic-select-menu-theme-preference")
            .is_some()
    );
    cx.simulate_keystrokes("escape");
    assert!(
        cx.debug_bounds("guic-select-menu-theme-preference")
            .is_none()
    );
    let trigger = cx
        .debug_bounds("guic-select-trigger-retention-mode")
        .expect("retention selector");
    assert!(dialog.contains(&trigger.center()));
    cx.simulate_click(trigger.center(), gpui::Modifiers::none());
    let packets = cx
        .debug_bounds("guic-select-item-2")
        .expect("packet limit option");
    cx.simulate_click(packets.center(), gpui::Modifiers::none());
    root.read_with(cx, |root, _| {
        assert_eq!(
            root.settings_file.settings.retention,
            RetentionPolicy::MaxPackets(1_000_000)
        );
        assert!(!root.retention_mode_expanded);
    });
    let limit = cx
        .debug_bounds("guic-input-number-Capture retention limit")
        .expect("packet limit");
    let dialog = cx
        .debug_bounds("utility-dialog")
        .expect("settings remain open");
    assert!(dialog.contains(&limit.bottom_right()));
    let selector = cx
        .debug_bounds("guic-select-trigger-retention-mode")
        .expect("retention selector");
    assert_eq!(selector.center().y, limit.center().y);
    cx.simulate_click(gpui::point(px(12.0), px(100.0)), gpui::Modifiers::none());
    assert!(cx.debug_bounds("utility-dialog").is_none());
}

#[gpui::test]
fn capture_limits_and_session_controls_fit_the_minimum_window(cx: &mut TestAppContext) {
    let root = root(cx);
    root.update(cx, |root, _| {
        root.settings_file.settings.retention = RetentionPolicy::MaxPackets(10_000_000);
        root.selected_interface = Some("missing".into());
        root.interfaces.clear();
        assert!(root.selected_adapter().is_none());
    });
    let (_, cx) = cx.add_window_view(|window, cx| guic::core::Root::new(root.clone(), window, cx));
    cx.simulate_resize(gpui::size(px(900.0), px(600.0)));
    cx.update(|window, cx| window.draw(cx).clear(cx));
    let snapshot = cx
        .debug_bounds("guic-input-number-Application snapshot length")
        .expect("snapshot");
    let retention = cx
        .debug_bounds("guic-input-number-Capture retention limit")
        .expect("limit");
    assert!(snapshot.size.width >= px(160.0));
    assert!(retention.size.width >= px(210.0));
    assert!(retention.right() <= px(900.0));
    root.update(cx, |root, cx| {
        let mut live = live_session();
        live.view.follow_mode = FollowMode::PausedForInspection;
        root.live_session = Some(live);
        cx.notify();
    });
    let before = cx.debug_bounds("packet-table").expect("table");
    root.update(cx, |root, cx| {
        root.settings_file
            .settings
            .recent_filters
            .push("udp".into());
        root.filter_error = Some("expected a value".into());
        cx.notify();
    });
    let after = cx.debug_bounds("packet-table").expect("table");
    assert_eq!(before, after);
    for selector in [
        "guic-button-analysis-tab-Statistics",
        "guic-select-trigger-time-display-mode",
        "guic-button-Jump to latest",
    ] {
        let bounds = cx.debug_bounds(selector).expect(selector);
        assert!(
            bounds.right() <= px(900.0) && bounds.bottom() <= after.top(),
            "{selector} {bounds:?}"
        );
    }
}

#[test]
fn narrow_layout_respects_explicit_column_sizes_and_byte_limits() {
    let default = PacketColumnSettings::default();
    let compact = fitted_columns(default, TimeDisplayMode::Relative, 884.0);
    assert!(
        compact
            .order
            .iter()
            .map(|c| compact.width(*c).unwrap_or(180))
            .sum::<u16>()
            <= 882
    );
    let custom = PacketColumnSettings {
        source: 255,
        ..default
    };
    assert_eq!(
        fitted_columns(custom, TimeDisplayMode::Relative, 884.0),
        custom
    );
    assert!(fitted_columns(default, TimeDisplayMode::Utc, 884.0).time >= 310);
    for (width, max, expected) in [
        (884., 32, 8),
        (1264., 32, 16),
        (2300., 32, 32),
        (2300., 8, 8),
    ] {
        assert_eq!(fitted_bytes_per_row(width, max), expected);
    }
}

#[gpui::test]
fn keyboard_shortcuts_survive_removing_the_focused_inspector(cx: &mut TestAppContext) {
    let root = root(cx);
    root.update(cx, |root, cx| {
        cx.bind_keys([
            gpui::KeyBinding::new("ctrl-2", ShowConversations, None),
            gpui::KeyBinding::new("ctrl-3", ShowEndpoints, None),
            gpui::KeyBinding::new("ctrl-1", ShowPackets, None),
        ]);
        root.session = Some(
            SessionModel::open(
                &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/samples/example.pcap"),
                RetentionPolicy::default(),
            )
            .expect("sample"),
        );
        root.reset_session_controls(cx);
    });
    let (_, cx) = cx.add_window_view(|window, cx| guic::core::Root::new(root.clone(), window, cx));
    cx.update(|window, cx| {
        root.read(cx).control_focus["details"]
            .clone()
            .focus(window, cx)
    });
    for (key, expected) in [
        ("ctrl-2", AnalysisTab::Conversations),
        ("ctrl-3", AnalysisTab::Endpoints),
        ("ctrl-1", AnalysisTab::Packets),
    ] {
        cx.simulate_keystrokes(key);
        cx.update(|window, cx| window.draw(cx).clear(cx));
        root.read_with(cx, |root, _| {
            assert_eq!(
                root.session
                    .as_ref()
                    .expect("session")
                    .view
                    .active_analysis_tab,
                expected
            )
        });
    }
}
