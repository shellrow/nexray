use super::analysis_layout::TABLE_ROW_HEIGHT;
use super::analysis_views::{conversation_filter, downsample_timeline};
use super::file_actions::records_for_scope;
use super::packet_list::{
    PacketRowSemantic, SearchDirection, append_bounded_preview, find_summary_match,
    format_packet_time, format_relative_time, packet_row_semantic,
};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use super::recovery::recovery_directory;
use super::recovery::{RecoveryFile, create_recovery_writer_in, discover_recovery_files_in};
use super::render::packet_workspace_dimensions;
use super::services::DefaultSessionService;
use super::settings::load_settings_with_recovery;
use super::*;
use bytes::Bytes;
use nexray_analysis::flow::FlowRecord;
use nexray_core::{
    CaptureCounters, CaptureFileFormat, CaptureTimestamp, EndpointSummary, PacketParseStatus,
    PacketRecord, PacketSummary, ProtocolId, RetentionPolicy,
};
use nexray_file::{CaptureFileError, CaptureReader, PcapNgStreamWriter};
use nexray_filter::compile;
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "linux")]
use std::time::Instant;

#[cfg(target_os = "macos")]
#[test]
fn macos_application_id_and_prerelease_data() {
    const CHILD: &str = "NEXRAY_TEST_APP_SUPPORT";
    let Some(home) = std::env::var_os(CHILD) else {
        let home = tempfile::tempdir().expect("temporary home");
        let result = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", "tests::macos_application_id_and_prerelease_data"])
            .env("HOME", home.path())
            .env(CHILD, home.path())
            .status()
            .expect("run with an isolated home");
        assert!(result.success());
        return;
    };

    let support = PathBuf::from(home).join("Library/Application Support");
    let current = support.join("com.foctal.nexray/settings.json");
    assert_eq!(settings_path().as_ref(), Some(&current));
    let previous = support.join("dev.shellrow.Nexray");
    fs::create_dir_all(previous.join("recovery")).expect("pre-release directories");
    let old_settings = previous.join("settings.json");
    SettingsFile::default()
        .save(&old_settings)
        .expect("old settings");
    assert_eq!(settings_read_path(&current), old_settings);
    SettingsFile::default()
        .save(&current)
        .expect("new settings");
    assert_eq!(settings_read_path(&current), current);

    let capture = previous.join("recovery/session.pcapng");
    fs::write(
        &capture,
        include_bytes!("../../../assets/samples/example.pcap"),
    )
    .expect("capture");
    assert_eq!(discover_recovery_files(), vec![capture]);
    assert_eq!(
        recovery_directory(),
        Some(support.join("com.foctal.nexray/recovery"))
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linux_paths_and_special_files() {
    use std::process::{Command, Stdio};
    const CASE: &str = "NEXRAY_QA_PATH_CASE";
    if let Ok(case) = std::env::var(CASE) {
        let directory = PathBuf::from(std::env::var_os("NEXRAY_QA_DIRECTORY").expect("directory"));
        if case == "relative-home" {
            assert!(settings_path().is_none());
            assert!(recovery_directory().is_none());
            return;
        }
        if case == "xdg-fallback" {
            assert_eq!(
                settings_path(),
                Some(directory.join(".config/nexray/settings.json"))
            );
            assert_eq!(
                recovery_directory(),
                Some(directory.join(".local/share/nexray/recovery"))
            );
            return;
        }
        if case == "xdg-absolute" {
            assert_eq!(
                settings_path(),
                Some(directory.join("config/nexray/settings.json"))
            );
            assert_eq!(
                recovery_directory(),
                Some(directory.join("data/nexray/recovery"))
            );
            return;
        }
        let path = directory.join("special.pcapng");
        if case == "directory" {
            fs::create_dir(&path).expect("directory fixture");
        } else {
            assert!(
                Command::new("mkfifo")
                    .arg(&path)
                    .status()
                    .expect("mkfifo")
                    .success()
            );
        }
        assert!(SettingsFile::load(&path).is_err());
        assert!(SettingsFile::default().save(&path).is_err());
        assert!(SessionModel::open(&path, RetentionPolicy::default()).is_err());
        assert!(discover_recovery_files_in(&directory).is_empty());
        let (_, warning) = load_settings_with_recovery(Some(&path));
        assert!(warning.is_some());
        assert!(
            path.exists(),
            "special files must not be renamed as corrupt settings"
        );
        fs::rename(&path, directory.join(".recovery.lock")).expect("lock fixture");
        assert!(create_recovery_writer_in(&directory, CaptureSessionId::new()).is_err());
        return;
    }
    for case in [
        "fifo",
        "directory",
        "relative-home",
        "xdg-fallback",
        "xdg-absolute",
    ] {
        let directory = tempfile::tempdir().expect("isolated state");
        let mut command = Command::new(std::env::current_exe().expect("test binary"));
        command
            .args([
                "--exact",
                "tests::linux_paths_and_special_files",
                "--nocapture",
            ])
            .env(CASE, case)
            .env("NEXRAY_QA_DIRECTORY", directory.path())
            .env("HOME", directory.path())
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .stdin(Stdio::null());
        match case {
            "relative-home" => {
                command.env("HOME", "relative-home");
            }
            "xdg-fallback" => {
                command
                    .env("XDG_CONFIG_HOME", "")
                    .env("XDG_DATA_HOME", "relative-data");
            }
            "xdg-absolute" => {
                command
                    .env("HOME", "relative-home")
                    .env("XDG_CONFIG_HOME", directory.path().join("config"))
                    .env("XDG_DATA_HOME", directory.path().join("data"));
            }
            _ => {}
        }
        let mut child = command.spawn().expect("child test");
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = child.try_wait().expect("child status") {
                assert!(status.success(), "case {case}: {status}");
                break;
            }
            if Instant::now() >= deadline {
                child.kill().expect("stop blocked child");
                child.wait().expect("reap child");
                panic!("case {case} blocked");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

#[cfg(unix)]
#[test]
fn regular_file_links_unicode_and_failed_settings_replacement() {
    use std::os::unix::fs::PermissionsExt as _;
    let directory = tempfile::tempdir().expect("directory");
    let path = directory.path().join("設定 e\u{301} 😀.json");
    SettingsFile::default().save(&path).expect("save");
    let link = directory.path().join("settings link.json");
    std::os::unix::fs::symlink(&path, &link).expect("symlink");
    assert!(SettingsFile::load(&link).is_ok());
    let before = fs::read(&path).expect("before");
    assert!(SettingsFile::default().save(&path.join("child")).is_err());
    assert_eq!(fs::read(&path).expect("after"), before);
    assert_eq!(
        fs::metadata(path).expect("metadata").permissions().mode() & 0o777,
        0o600
    );
}

struct RecordingSessionService(AtomicBool);

impl SessionService for RecordingSessionService {
    fn create_view(
        &self,
        session_id: CaptureSessionId,
        packet_ids: Arc<[PacketId]>,
    ) -> CaptureSessionViewState {
        self.0.store(true, Ordering::Relaxed);
        CaptureSessionViewState::new(session_id, packet_ids)
    }
}

pub(super) fn synthetic_record(id: u64) -> PacketRecord {
    PacketRecord {
        id: PacketId(id),
        source_interface: None,
        source_timestamp_resolution: None,
        pcapng: None,
        timestamp: CaptureTimestamp {
            unix_nanos: i128::from(id) * 1_000_000,
        },
        original_len: 4,
        captured_len: 4,
        bytes: Bytes::from_static(&[1, 2, 3, 4]),
        summary: PacketSummary::default(),
        parse_status: PacketParseStatus::Unsupported,
    }
}
#[test]
fn file_session_pipeline_keeps_pcapng_metadata_through_save() {
    let directory = tempfile::tempdir().expect("directory");
    let original = directory.path().join("source.pcapng");
    fs::write(
        &original,
        include_bytes!("../../nexray-file/tests/fixtures/wireshark-arp.pcapng"),
    )
    .expect("fixture");
    let session = SessionModel::open(&original, RetentionPolicy::default()).expect("open");
    let packet = session.store.get(PacketId(1)).expect("packet");
    assert!(packet.pcapng.is_some());
    let saved = directory.path().join("saved.pcapng");
    nexray_file::save_atomic(
        &saved,
        CaptureFileFormat::PcapNg,
        session.store.snapshot().records.iter().cloned(),
    )
    .expect("save");
    let reopened = SessionModel::open(&saved, RetentionPolicy::default()).expect("reopen");
    assert_eq!(packet, reopened.store.get(PacketId(1)).expect("packet"));
}

#[test]
fn recovery_quota_reserves_capacity_and_excludes_active_writers() {
    let directory = tempfile::tempdir().expect("directory");
    let mut writers = Vec::new();
    for _ in 0..4 {
        let (_, writer) =
            create_recovery_writer_in(directory.path(), CaptureSessionId::new()).expect("writer");
        let mut writer = writer.expect("writer available");
        writer.write_packet(&synthetic_record(1)).expect("packet");
        writer.flush().expect("flush");
        writers.push(writer);
    }
    assert!(discover_recovery_files_in(directory.path()).is_empty());
    assert!(create_recovery_writer_in(directory.path(), CaptureSessionId::new()).is_err());
    drop(writers);
    assert_eq!(discover_recovery_files_in(directory.path()).len(), 4);
}

#[test]
fn retention_expires_filtered_statistics_and_keeps_new_packets_dirty() {
    let store = Arc::new(PacketStore::new(RetentionPolicy::MaxPackets(2)));
    store.append(synthetic_record(1));
    store.append(synthetic_record(2));
    let snapshot = store.snapshot();
    let mut session = LiveSessionModel {
        store: Arc::clone(&store),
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
        saved_generation: Some(snapshot.generation),
        save_destination: None,
        recovery_path: None,
        recovery_warning: Arc::new(Mutex::new(None)),
        presented_generation: snapshot.generation,
        analysis: SessionAnalysis::new(
            CaptureSessionViewState::new(CaptureSessionId::new(), snapshot.packet_ids()),
            Arc::new(RwLock::new(VecDeque::new())),
        ),
        capture_start: None,
        started_at: None,
        capture_elapsed: Duration::ZERO,
    };
    session.view.applied_filter = Some(compile("frame.len >= 0").expect("filter"));
    session.rebuild_presentation(&snapshot.records, TimeDisplayMode::Relative);
    session.view.select(PacketId(1));
    assert!(!session.is_dirty());
    assert_eq!(
        session
            .filtered_statistics
            .as_ref()
            .expect("filtered")
            .snapshot()
            .total_packets,
        2
    );
    store.append(synthetic_record(3));
    session.refresh(TimeDisplayMode::Relative);
    assert!(session.is_dirty());
    let directory = tempfile::tempdir().expect("recovery directory");
    let recovery = directory.path().join("unsaved.pcapng");
    fs::write(&recovery, b"recovery").expect("recovery file");
    let saved = directory.path().join("saved.pcapng");
    fs::write(&saved, b"saved capture").expect("saved file");
    session.recovery_path = Some(recovery.clone());
    let unrelated = Arc::new(PacketStore::new(RetentionPolicy::Unlimited));
    assert!(!session.mark_saved(&unrelated, snapshot.generation, Path::new("wrong.pcapng")));
    assert!(session.save_destination.is_none());
    assert!(session.mark_saved(&store, snapshot.generation, &saved));
    assert!(session.is_dirty());
    assert!(recovery.exists());
    assert!(session.mark_saved(&store, store.metadata().generation, &saved));
    assert!(!session.is_dirty());
    assert!(!recovery.exists());
    assert!(session.filtered_statistics.is_none());
    assert!(session.filtered_flows.is_none());
    assert!(session.view.selected_packet.is_none());
    assert!(session.view.selected_packets.is_empty());
    assert_eq!(
        session
            .view
            .visible_packet_ids
            .read()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![PacketId(2), PacketId(3)]
    );
    session.rebuild_presentation(&store.snapshot().records, TimeDisplayMode::Relative);
    assert_eq!(
        session
            .filtered_statistics
            .as_ref()
            .expect("refreshed")
            .snapshot()
            .total_packets,
        2
    );
}

#[test]
fn settings_reject_non_objects_invalid_versions_and_oversized_input() {
    let directory = tempfile::tempdir().expect("directory");
    let path = directory.path().join("settings.json");
    for input in [
        "null",
        "[]",
        "42",
        "true",
        r#"{"schema_version":4294967297}"#,
        r#"{"schema_version":-1}"#,
        r#"{"schema_version":"1"}"#,
    ] {
        fs::write(&path, input).expect("fixture");
        assert!(SettingsFile::load(&path).is_err(), "{input}");
    }
    fs::write(&path, vec![b' '; 1024 * 1024 + 1]).expect("fixture");
    assert!(SettingsFile::load(&path).is_err());
}

#[test]
fn recovery_preserves_complete_prefix_but_normal_open_rejects_truncation() {
    let directory = tempfile::tempdir().expect("directory");
    let path = directory.path().join("recovery.pcapng");
    nexray_file::save_atomic(
        &path,
        CaptureFileFormat::PcapNg,
        [synthetic_record(1), synthetic_record(2)],
    )
    .expect("fixture");
    let mut bytes = fs::read(&path).expect("read");
    bytes.truncate(bytes.len() - 1);
    fs::write(&path, &bytes).expect("truncate");
    assert!(SessionModel::open(&path, RetentionPolicy::Unlimited).is_err());
    let recovered = SessionModel::open_with_recovery(
        &path,
        RetentionPolicy::Unlimited,
        &CancellationToken::default(),
        &mut |_, _, _| {},
        &DefaultSessionService,
        true,
    )
    .expect("recover prefix");
    assert_eq!(recovered.store.len(), 1);
    assert!(recovered.recovery_truncated);
    assert_eq!(fs::read(&path).expect("original"), bytes);
}

#[test]
fn import_rejects_retention_loss_instead_of_silently_discarding_packets() {
    let directory = tempfile::tempdir().expect("directory");
    let path = directory.path().join("capture.pcapng");
    nexray_file::save_atomic(
        &path,
        CaptureFileFormat::PcapNg,
        [synthetic_record(1), synthetic_record(2)],
    )
    .expect("fixture");
    assert!(SessionModel::open(&path, RetentionPolicy::MaxPackets(1)).is_err());
}

#[test]
fn recovery_output_refuses_to_exceed_its_disk_budget() {
    use std::io::Write as _;
    let directory = tempfile::tempdir().expect("directory");
    let path = directory.path().join("recovery");
    let mut writer = RecoveryFile {
        file: fs::File::create(&path).expect("file"),
        remaining: 4,
    };
    writer.write_all(b"test").expect("within budget");
    assert!(writer.write_all(b"more").is_err());
    assert_eq!(fs::metadata(path).expect("metadata").len(), 4);
}

#[test]
fn settings_round_trip() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("settings.json");
    let settings = SettingsFile::default();
    settings.save(&path).expect("save");
    assert_eq!(SettingsFile::load(&path).expect("load"), settings);
}

#[test]
fn corrupt_settings_are_backed_up_and_reset() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("settings.json");
    fs::write(&path, b"not json").expect("write corrupt settings");
    let (settings, warning) = load_settings_with_recovery(Some(&path));
    assert_eq!(settings, SettingsFile::default());
    assert!(warning.is_some());
    assert!(!path.exists());
    assert_eq!(
        fs::read_dir(directory.path())
            .expect("read settings directory")
            .filter_map(Result::ok)
            .count(),
        1
    );
}

#[test]
fn recent_items_are_deduplicated_and_bounded() {
    let mut items = vec![2, 1];
    remember_recent(&mut items, 1, 2);
    assert_eq!(items, vec![1, 2]);
    remember_recent(&mut items, 3, 2);
    assert_eq!(items, vec![3, 1]);
}

#[test]
fn conversation_actions_generate_valid_bidirectional_filters() {
    let flow = FlowRecord {
        id: nexray_core::FlowId(1),
        key: nexray_analysis::flow::FlowKey {
            transport: nexray_analysis::flow::TransportProtocol::Tcp,
            endpoint_a: nexray_analysis::flow::SocketEndpoint {
                address: "192.0.2.1".parse().expect("address"),
                port: 443,
            },
            endpoint_b: nexray_analysis::flow::SocketEndpoint {
                address: "2001:db8::1".parse().expect("address"),
                port: 52_000,
            },
        },
        first_seen: CaptureTimestamp::UNIX_EPOCH,
        last_seen: CaptureTimestamp::UNIX_EPOCH,
        packets_ab: 1,
        packets_ba: 1,
        bytes_ab: 64,
        bytes_ba: 64,
        tcp: Some(nexray_analysis::flow::TcpFlowState::default()),
    };
    let filter = conversation_filter(&flow);
    let compiled = compile(&filter);
    assert!(compiled.is_ok(), "{filter}: {compiled:?}");
}

#[test]
fn recovery_discovery_ignores_empty_and_malformed_files() {
    let directory = tempfile::tempdir().expect("tempdir");
    let valid = directory.path().join("valid.pcapng");
    let empty = directory.path().join("empty.pcapng");
    let malformed = directory.path().join("malformed.pcapng");
    nexray_file::save_atomic(&valid, CaptureFileFormat::PcapNg, [synthetic_record(1)])
        .expect("save valid recovery");
    PcapNgStreamWriter::new(fs::File::create(&empty).expect("create empty recovery"))
        .expect("write pcapng header")
        .flush()
        .expect("flush empty recovery");
    fs::write(&malformed, b"not a capture").expect("write malformed recovery");

    assert_eq!(discover_recovery_files_in(directory.path()), vec![valid]);
}
#[test]
fn hex_rows_include_offset_hex_and_ascii() {
    assert_eq!(
        hex_rows(b"AB\0", 16)[0],
        "00000000  41 42 00                                         AB."
    );
}
#[test]
fn selection_is_host_owned() {
    let mut state = CaptureSessionViewState::new(
        CaptureSessionId::new(),
        Arc::from([PacketId(1), PacketId(2)]),
    );
    state.select(PacketId(2));
    assert_eq!(state.selected_packet, Some(PacketId(2)));
}

#[test]
fn selection_supports_ranges_and_independent_toggles() {
    let mut state = CaptureSessionViewState::new(
        CaptureSessionId::new(),
        Arc::from([PacketId(1), PacketId(2), PacketId(3), PacketId(4)]),
    );
    state.select(PacketId(2));
    state.select_with_intent(PacketId(4), true, false);
    assert_eq!(
        state.selected_packets.iter().copied().collect::<Vec<_>>(),
        vec![PacketId(2), PacketId(3), PacketId(4)]
    );
    assert_eq!(state.selected_packet, Some(PacketId(4)));

    state.select_with_intent(PacketId(3), false, true);
    assert_eq!(
        state.selected_packets.iter().copied().collect::<Vec<_>>(),
        vec![PacketId(2), PacketId(4)]
    );
}

#[test]
fn packet_color_semantics_prioritize_errors_and_resets() {
    let mut packet = synthetic_record(1);
    packet.summary.protocol = ProtocolId::Icmp;
    assert_eq!(packet_row_semantic(&packet), PacketRowSemantic::Control);
    packet.summary.protocol = ProtocolId::Tcp;
    packet.summary.tcp_flags = Some(nexray_core::TcpFlagsSummary {
        rst: true,
        ..nexray_core::TcpFlagsSummary::default()
    });
    assert_eq!(packet_row_semantic(&packet), PacketRowSemantic::Reset);
    packet.parse_status = PacketParseStatus::Malformed(nexray_core::PacketParseIssue {
        message: Arc::from("fixture"),
    });
    assert_eq!(packet_row_semantic(&packet), PacketRowSemantic::Malformed);
}

#[test]
fn follow_mode_resumes_at_tail_without_treating_appends_as_user_scroll() {
    assert_eq!(
        resume_follow_mode(FollowMode::FollowingTail, false),
        FollowMode::FollowingTail
    );
    assert_eq!(
        resume_follow_mode(FollowMode::PausedByUser, true),
        FollowMode::FollowingTail
    );
    assert_eq!(
        resume_follow_mode(FollowMode::PausedByUser, false),
        FollowMode::PausedByUser
    );
}

#[test]
fn packet_workspace_grows_with_window_height() {
    let compact = packet_workspace_dimensions(820.0, 42, 0.0);
    let tall = packet_workspace_dimensions(1_180.0, 42, 0.0);
    assert!(tall.0 > compact.0);
    assert!(tall.1 > compact.1);
    for height in [528.0, 820.0, 1180.0] {
        for extra in [0.0, 48.0] {
            for percent in [25, 42, 70] {
                let (list, inspector) = packet_workspace_dimensions(height, percent, extra);
                assert!((list + inspector + 41.0 + 104.0 + extra - height).abs() < 0.01);
                assert!(list >= 2.0 * TABLE_ROW_HEIGHT && inspector >= 150.0);
                assert_eq!(list % TABLE_ROW_HEIGHT, 0.0);
            }
        }
    }
}

#[test]
fn export_scopes_write_only_the_requested_packets() {
    let store = PacketStore::new(RetentionPolicy::Unlimited);
    for id in 1..=3 {
        store.append(synthetic_record(id));
    }
    let mut view = CaptureSessionViewState::new(
        CaptureSessionId::new(),
        Arc::from([PacketId(2), PacketId(3)]),
    );
    view.select(PacketId(3));
    let (displayed, _) = records_for_scope(&store, &view, ExportScope::DisplayedPackets);
    let (selected, _) = records_for_scope(&store, &view, ExportScope::SelectedPackets);
    assert_eq!(
        displayed.iter().map(|record| record.id).collect::<Vec<_>>(),
        [PacketId(2), PacketId(3)]
    );
    assert_eq!(selected[0].id, PacketId(3));

    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("selected.pcapng");
    nexray_file::save_atomic(&path, CaptureFileFormat::PcapNg, selected).expect("save selected");
    let mut reader = CaptureReader::new(fs::File::open(path).expect("open")).expect("reader");
    assert!(reader.next_packet().expect("read").is_some());
    assert!(reader.next_packet().expect("eof").is_none());
}

#[test]
fn capture_open_reports_progress_and_honors_cancellation() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("large.pcapng");
    nexray_file::save_atomic(
        &path,
        CaptureFileFormat::PcapNg,
        (1..=3).map(synthetic_record),
    )
    .expect("save fixture");
    let cancellation = CancellationToken::default();
    let cancel_from_progress = cancellation.clone();
    let mut observed = Vec::new();
    let result = SessionModel::open_cancellable(
        &path,
        RetentionPolicy::Unlimited,
        &cancellation,
        &mut |packets, bytes, _| {
            observed.push((packets, bytes));
            cancel_from_progress.cancel();
        },
        &DefaultSessionService,
    );
    assert!(matches!(result, Err(CaptureFileError::Cancelled)));
    assert_eq!(observed, vec![(1, 4)]);
}

#[test]
fn capture_open_uses_the_injected_session_service() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("service.pcapng");
    nexray_file::save_atomic(&path, CaptureFileFormat::PcapNg, [synthetic_record(1)])
        .expect("save fixture");
    let sessions = RecordingSessionService(AtomicBool::new(false));
    SessionModel::open_cancellable(
        &path,
        RetentionPolicy::Unlimited,
        &CancellationToken::default(),
        &mut |_, _, _| {},
        &sessions,
    )
    .expect("open capture");
    assert!(sessions.0.load(Ordering::Relaxed));
}

#[test]
fn progressive_open_preview_is_bounded_to_the_newest_rows() {
    let mut rows = VecDeque::new();
    for id in 1..=4 {
        append_bounded_preview(&mut rows, &synthetic_record(id), 1_000_000, 2);
    }
    assert_eq!(
        rows.iter().map(|row| row.id).collect::<Vec<_>>(),
        [PacketId(3), PacketId(4)]
    );
}

#[test]
fn lazy_detail_cache_preserves_protocol_expansion_across_packets() {
    let store = PacketStore::new(RetentionPolicy::Unlimited);
    for id in 1..=2 {
        let mut record = synthetic_record(id);
        record.bytes = Bytes::from_static(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x12, 0x34]);
        record.original_len = 14;
        record.captured_len = 14;
        store.append(record);
    }
    let mut analysis = SessionAnalysis::new(
        CaptureSessionViewState::new(
            CaptureSessionId::new(),
            Arc::from([PacketId(1), PacketId(2)]),
        ),
        Arc::new(RwLock::new(VecDeque::new())),
    );
    analysis.view.select(PacketId(1));
    analysis.refresh_detail_cache(&store);
    let ethernet = analysis
        .detail_cache
        .as_ref()
        .and_then(|(_, nodes)| {
            nodes
                .iter()
                .find(|node| node.label.as_ref() == "Ethernet II")
        })
        .expect("Ethernet detail");
    analysis
        .expanded_detail_types
        .insert(ethernet.label.to_string());

    analysis.view.select(PacketId(2));
    analysis.refresh_detail_cache(&store);
    assert!(analysis.expanded_detail_types.contains("Ethernet II"));
    assert_eq!(
        analysis.detail_cache.as_ref().map(|(id, _)| *id),
        Some(PacketId(2))
    );
}

#[test]
fn session_source_unifies_live_and_capture_file_labels() {
    let live = SessionSource::Live {
        interface: "en0".to_owned(),
    };
    assert_eq!(live.label(), "en0");
    assert_eq!(live.path(), None);
    let source = SessionSource::CaptureFile {
        path: PathBuf::from("capture.pcapng"),
        format: CaptureFileFormat::PcapNg,
    };
    assert_eq!(source.label(), "capture.pcapng");
    assert_eq!(source.path(), Some(Path::new("capture.pcapng")));
}

#[test]
fn relative_time_is_stable_and_does_not_use_float_formatting() {
    assert_eq!(format_relative_time(12_345_678_901), "12.345678");
    assert_eq!(format_relative_time(-1_250_000), "-0.001250");
}

#[test]
fn packet_time_modes_keep_integer_precision() {
    assert_eq!(
        format_packet_time(
            2_250_000_000,
            1_000_000_000,
            None,
            TimeDisplayMode::Relative
        ),
        "1.250000"
    );
    assert_eq!(
        format_packet_time(
            2_250_000_000,
            1_000_000_000,
            Some(2_000_000_000),
            TimeDisplayMode::Delta,
        ),
        "0.250000"
    );
    assert_eq!(
        format_packet_time(0, 0, None, TimeDisplayMode::Utc),
        "1970-01-01 00:00:00.000000 UTC"
    );
}

#[test]
fn settings_without_time_mode_migrate_to_relative() {
    let value = serde_json::json!({
        "schema_version": 1,
        "settings": {
            "theme": "System",
            "promiscuous": true,
            "snapshot_length": 262144,
            "retention": "Unlimited",
            "hex_bytes_per_row": 16,
            "recent_files": [],
            "recent_filters": [],
            "protocol_colorization": true
        }
    });
    let settings: SettingsFile = serde_json::from_value(value).expect("legacy settings");
    assert_eq!(
        settings.settings.time_display_mode,
        TimeDisplayMode::Relative
    );
}

#[test]
fn legacy_unversioned_settings_migrate_with_layout_defaults() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("settings.json");
    fs::write(&path, br#"{"settings":{"promiscuous":false}}"#).expect("write legacy settings");
    let settings = SettingsFile::load(&path).expect("migrate settings");
    assert_eq!(settings.schema_version, 1);
    assert!(!settings.settings.promiscuous);
    assert_eq!(settings.settings.inspector_height_percent, 42);
    assert_eq!(
        settings.settings.packet_columns,
        PacketColumnSettings::default()
    );
}

#[test]
fn packet_summary_search_is_case_insensitive_directional_and_wraps() {
    let mut rows = VecDeque::new();
    for (id, info) in [(1, "TCP SYN"), (2, "DNS query"), (3, "TCP ACK")] {
        let mut packet = synthetic_record(id);
        packet.summary.info = Arc::from(info);
        rows.push_back(PacketTableRow::from_packet(&packet, 1_000_000));
    }

    let first = find_summary_match(&rows, "tcp", None, SearchDirection::Next).expect("first match");
    assert_eq!(
        (first.packet_id, first.match_ordinal, first.match_count),
        (PacketId(1), 1, 2)
    );
    let second = find_summary_match(&rows, "TCP", Some(first.packet_id), SearchDirection::Next)
        .expect("second match");
    assert_eq!((second.packet_id, second.match_ordinal), (PacketId(3), 2));
    let wrapped = find_summary_match(&rows, "tcp", Some(second.packet_id), SearchDirection::Next)
        .expect("wrapped match");
    assert_eq!(wrapped.packet_id, PacketId(1));
    let previous = find_summary_match(
        &rows,
        "tcp",
        Some(first.packet_id),
        SearchDirection::Previous,
    )
    .expect("previous wrapped match");
    assert_eq!(previous.packet_id, PacketId(3));
}

#[test]
fn packet_summary_search_does_not_mutate_displayed_rows() {
    let mut rows = VecDeque::new();
    let mut packet = synthetic_record(1);
    packet.summary.info = Arc::from("search target");
    rows.push_back(PacketTableRow::from_packet(&packet, 1_000_000));
    let original_ids = rows.iter().map(|row| row.id).collect::<Vec<_>>();

    assert!(find_summary_match(&rows, "target", None, SearchDirection::Next).is_some());
    assert_eq!(
        rows.iter().map(|row| row.id).collect::<Vec<_>>(),
        original_ids
    );
}

#[test]
fn statistics_downsampling_is_bounded_and_preserves_totals() {
    let timeline = (0..1_001)
        .map(|index| nexray_analysis::stats::TimeBucket {
            start_unix_nanos: index,
            packets: 1,
            bytes: 64,
        })
        .collect::<Vec<_>>();
    let points = downsample_timeline(&timeline, 100);
    assert!(points.len() <= 100);
    assert_eq!(
        points.iter().map(|(_, packets, _)| packets).sum::<u64>(),
        1_001
    );
    assert_eq!(
        points.iter().map(|(_, _, bytes)| bytes).sum::<u64>(),
        64_064
    );
}

#[test]
fn pcap_open_uses_shared_decode_store_and_filter_pipeline() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("capture.pcap");
    let frame = Bytes::from_static(&[
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00, 0x45, 0, 0, 40, 0, 1, 0x40, 0, 64, 6, 0,
        0, 192, 168, 1, 1, 192, 168, 1, 2, 0x01, 0xbb, 0xcb, 0xb0, 0, 0, 0, 1, 0, 0, 0, 0, 0x50,
        0x02, 0x20, 0, 0, 0, 0, 0,
    ]);
    let record = PacketRecord {
        id: PacketId(1),
        source_interface: None,
        source_timestamp_resolution: None,
        pcapng: None,
        timestamp: CaptureTimestamp::UNIX_EPOCH,
        original_len: frame.len() as u32,
        captured_len: frame.len() as u32,
        bytes: frame,
        summary: PacketSummary {
            protocol: ProtocolId::Ethernet,
            source: EndpointSummary::default(),
            destination: EndpointSummary::default(),
            info: Arc::from("fixture"),
            vlan_id: None,
            ip_protocol: None,
            src_port: None,
            dst_port: None,
            tcp_flags: None,
            tcp_sequence: None,
            tcp_acknowledgment: None,
        },
        parse_status: PacketParseStatus::Parsed,
    };
    nexray_file::save_atomic(&path, CaptureFileFormat::Pcap, [record]).expect("save fixture");
    let mut session = SessionModel::open(&path, RetentionPolicy::Unlimited).expect("open capture");
    let opened = session.store.get(PacketId(1)).expect("stored packet");
    assert_eq!(
        opened.source_interface,
        Some(nexray_core::SessionInterfaceId(0))
    );
    assert_eq!(
        opened.source_timestamp_resolution,
        Some(nexray_core::TimestampResolution::NANOSECONDS)
    );
    let store = Arc::clone(&session.store);
    session
        .view
        .apply_filter("tcp.dst_port == 52144", &store)
        .expect("apply filter");
    assert_eq!(
        session
            .view
            .visible_packet_ids
            .read()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![PacketId(1)]
    );
    assert_eq!(session.flows.len(), 1);
}
