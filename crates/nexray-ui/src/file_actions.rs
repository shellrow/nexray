#[cfg(test)]
use super::CaptureSessionViewState;
use super::packet_list::{append_bounded_preview, set_import_time_mode};
use super::recovery::{remove_recovery_after_save, same_capture_path};
use super::{
    ExportScope, ExportSource, LoadOperation, LoadProgress, NexrayRoot, SaveOperation,
    SessionModel, SessionSource, file_dialog,
};
use gpui::{Context, PromptLevel, Window};
#[cfg(test)]
use nexray_analysis::store::PacketStore;
#[cfg(test)]
use nexray_core::PacketRecord;
use nexray_core::{CancellationToken, CaptureFileFormat, RetentionPolicy};
use nexray_file::{CaptureFileError, SaveProgress};
use parking_lot::{Mutex, RwLock};
use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

impl NexrayRoot {
    pub(super) fn choose_capture(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let expected_session = self.active_session_id();
        let confirmation = self
            .live_session
            .as_ref()
            .filter(|session| session.needs_discard_confirmation())
            .map(|_| {
                window.prompt(
                    PromptLevel::Warning,
                    "Discard the unsaved capture?",
                    Some("Opening another capture will replace packets that have not been saved."),
                    &["Cancel", "Discard Unsaved Capture"],
                    cx,
                )
            });
        cx.spawn_in(window, async move |this, cx| {
            if let Some(confirmation) = confirmation
                && confirmation.await != Ok(1)
            {
                return;
            }
            let selection = match cx.update(|_, app| file_dialog::open(app)) {
                Ok(selection) => selection,
                Err(error) => {
                    let _ = this.update_in(cx, |this, _, cx| {
                        this.report_error(error.to_string());
                        cx.notify();
                    });
                    return;
                }
            };
            let path = match selection.await {
                Ok(path) => path,
                Err(error) => {
                    let _ = this.update_in(cx, |this, _, cx| {
                        this.report_error(error.to_string());
                        cx.notify();
                    });
                    return;
                }
            };
            let Some(path) = path else { return };
            let _ = this.update_in(cx, |this, window, cx| {
                window.focus(&this.workspace_focus, cx);
                if this.check_dialog_session(expected_session) {
                    this.open_capture_path(path, cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Receive native file-open requests without blocking the GUI event loop.
    pub fn listen_for_file_requests(
        &mut self,
        requests: crossbeam_channel::Receiver<Result<PathBuf, String>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        cx.spawn_in(window, async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(100))
                    .await;
                if this.upgrade().is_none() {
                    break;
                }
                match requests.try_recv() {
                    Ok(request) => {
                        if this
                            .update_in(cx, |this, window, cx| {
                                match request {
                                    Ok(path) => this.request_open_capture_path(path, window, cx),
                                    Err(error) => this.report_error(error),
                                }
                                cx.notify();
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(crossbeam_channel::TryRecvError::Disconnected) => break,
                    Err(crossbeam_channel::TryRecvError::Empty) => {}
                }
            }
        })
        .detach();
    }

    pub(super) fn request_open_capture_path(
        &mut self,
        path: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.workspace_focus.focus(window, cx);
        if self
            .live_session
            .as_ref()
            .is_none_or(|session| !session.needs_discard_confirmation())
        {
            self.open_capture_path(path, cx);
            return;
        }
        let confirmation = window.prompt(
            PromptLevel::Warning,
            "Discard the unsaved capture?",
            Some("Opening this capture replaces the current session only after loading succeeds."),
            &["Cancel", "Discard and Open"],
            cx,
        );
        let expected_session = self.active_session_id();
        cx.spawn_in(window, async move |this, cx| {
            if confirmation.await == Ok(1) {
                let _ = this.update_in(cx, |this, _, cx| {
                    if this.check_dialog_session(expected_session) {
                        this.open_capture_path(path, cx);
                    }
                    cx.notify();
                });
            }
        })
        .detach();
    }

    pub(super) fn open_capture_path(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        if self.load_operation.is_some() {
            self.report_error("Another capture is already opening".to_owned());
            cx.notify();
            return;
        }
        if !path.is_file() {
            self.settings_file
                .settings
                .recent_files
                .retain(|candidate| candidate != &path);
            self.persist_settings();
            self.report_error(format!(
                "The recent capture is missing or is not a file: {}",
                path.display()
            ));
            cx.notify();
            return;
        }
        // Recent files and Save must not depend on the next launch's working directory.
        let path = match std::path::absolute(&path) {
            Ok(path) => path,
            Err(error) => {
                self.report_error(error.to_string());
                cx.notify();
                return;
            }
        };
        self.supersede_filter_scan();
        let open_path = path.clone();
        let cancellation = CancellationToken::default();
        let progress = Arc::new(Mutex::new(LoadProgress::default()));
        let preview_rows = Arc::new(RwLock::new(VecDeque::new()));
        let total_bytes = fs::metadata(&path).map_or(0, |metadata| metadata.len());
        self.load_operation = Some(LoadOperation {
            cancellation: cancellation.clone(),
            progress: Arc::clone(&progress),
            source: path.clone(),
            total_bytes,
            preview_rows: Arc::clone(&preview_rows),
        });
        self.startup_error = None;
        self.status_message = format!("Opening {}", path.display());
        let files = Arc::clone(&self.services.files);
        let sessions = Arc::clone(&self.services.sessions);
        let time_mode = self.settings_file.settings.time_display_mode;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    let mut capture_start = None;
                    let session = files.open(
                        &open_path,
                        RetentionPolicy::default(),
                        &cancellation,
                        &mut |packets_loaded, captured_bytes_loaded, packet| {
                            *progress.lock() = LoadProgress {
                                packets_loaded,
                                captured_bytes_loaded,
                            };
                            let start = *capture_start.get_or_insert(packet.timestamp.unix_nanos);
                            let mut rows = preview_rows.write();
                            append_bounded_preview(&mut rows, packet, start, 5_000);
                        },
                        sessions.as_ref(),
                    )?;
                    set_import_time_mode(&session.table_rows, time_mode, &cancellation)?;
                    if cancellation.is_cancelled() {
                        return Err(CaptureFileError::Cancelled);
                    }
                    Ok(session)
                })
                .await;
            let _ = this.update_in(cx, |this, _, cx| {
                let cancelled = this
                    .load_operation
                    .take()
                    .is_some_and(|operation| operation.cancellation.is_cancelled());
                let result = if cancelled {
                    Err(CaptureFileError::Cancelled)
                } else {
                    result
                };
                match result {
                    Ok(session) => {
                        this.supersede_filter_scan();
                        if let Some(live) = &mut this.live_session {
                            live.discard_recovery();
                        }
                        this.live_session = None;
                        this.status_message = format!("Opened {} packets", session.store.len());
                        this.set_utility_view(None);
                        this.session = Some(session);
                        this.reset_session_controls(cx);
                        this.startup_error = None;
                        this.remember_recent_file(path);
                    }
                    Err(CaptureFileError::Cancelled) => {
                        this.startup_error = None;
                        this.status_message = "Opening capture cancelled".to_owned();
                    }
                    Err(error) => this.report_error(error.to_string()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn recover_latest_capture(&mut self, cx: &mut Context<Self>) {
        if self.load_operation.is_some() || self.session.is_some() || self.live_session.is_some() {
            return;
        }
        let Some(path) = self.recovery_files.first().cloned() else {
            return;
        };
        let cancellation = CancellationToken::default();
        self.load_operation = Some(LoadOperation {
            cancellation: cancellation.clone(),
            progress: Arc::new(Mutex::new(LoadProgress::default())),
            source: path.clone(),
            total_bytes: fs::metadata(&path).map_or(0, |metadata| metadata.len()),
            preview_rows: Arc::new(RwLock::new(VecDeque::new())),
        });
        self.status_message = "Recovering capture".to_owned();
        cx.notify();
        let sessions = Arc::clone(&self.services.sessions);
        let time_mode = self.settings_file.settings.time_display_mode;
        cx.spawn(async move |this, cx| {
            let recovery_path = path.clone();
            let result = cx
                .background_executor()
                .spawn(async move {
                    let session = SessionModel::open_with_recovery(
                        &recovery_path,
                        RetentionPolicy::default(),
                        &cancellation,
                        &mut |_, _, _| {},
                        sessions.as_ref(),
                        true,
                    )?;
                    set_import_time_mode(&session.table_rows, time_mode, &cancellation)?;
                    if cancellation.is_cancelled() {
                        return Err(CaptureFileError::Cancelled);
                    }
                    Ok(session)
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                let cancelled = this
                    .load_operation
                    .take()
                    .is_some_and(|operation| operation.cancellation.is_cancelled());
                let result = if cancelled {
                    Err(CaptureFileError::Cancelled)
                } else {
                    result
                };
                match result {
                    Ok(session) => {
                        this.supersede_filter_scan();
                        let mut session = session;
                        session.recovery_source = Some(path.clone());
                        this.live_session = None;
                        let truncated = session.recovery_truncated;
                        this.session = Some(session);
                        this.reset_session_controls(cx);
                        this.recovery_files.retain(|candidate| candidate != &path);
                        this.startup_error = None;
                        this.status_message = format!(
                            "Recovered {}{}",
                            path.display(),
                            if truncated {
                                " · incomplete final record omitted; original recovery preserved"
                            } else {
                                ""
                            }
                        );
                    }
                    Err(error) => this.report_error(error.to_string()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn export_source(&self, scope: ExportScope) -> Option<ExportSource> {
        let (store, view) = if let Some(session) = &self.live_session {
            (&session.store, &session.view)
        } else if let Some(session) = &self.session {
            (&session.store, &session.view)
        } else {
            return None;
        };
        let metadata = store.metadata();
        let included = match scope {
            ExportScope::EntireSession => None,
            ExportScope::DisplayedPackets => Some(
                view.visible_packet_ids
                    .read()
                    .iter()
                    .copied()
                    .collect::<BTreeSet<_>>(),
            ),
            ExportScope::SelectedPackets => Some(view.selected_packets.clone()),
        };
        let packet_count = included.as_ref().map_or_else(
            || u64::try_from(metadata.retained_packets).unwrap_or(u64::MAX),
            |ids| u64::try_from(ids.len()).unwrap_or(u64::MAX),
        );
        Some(ExportSource {
            store: Arc::clone(store),
            included,
            packet_count,
        })
    }

    pub(super) fn save_capture(&mut self, scope: ExportScope, cx: &mut Context<Self>) {
        self.save_capture_as(scope, false, cx);
    }

    pub(super) fn save_capture_as(
        &mut self,
        scope: ExportScope,
        force_dialog: bool,
        cx: &mut Context<Self>,
    ) {
        if self.save_operation.is_some() {
            self.report_error("A save or export operation is already running".to_owned());
            return;
        }
        let Some(source) = self.export_source(scope) else {
            self.report_error("No capture session is open".to_owned());
            return;
        };
        if source.packet_count == 0 {
            self.report_error(match scope {
                ExportScope::SelectedPackets => "Select at least one packet to export".to_owned(),
                ExportScope::DisplayedPackets => {
                    "No displayed packets are available to export".to_owned()
                }
                ExportScope::EntireSession => "The capture session contains no packets".to_owned(),
            });
            return;
        }
        let expected_session = self.active_session_id();
        let suggested_name = match scope {
            ExportScope::EntireSession => "capture.pcapng",
            ExportScope::DisplayedPackets => "displayed-packets.pcapng",
            ExportScope::SelectedPackets => "selected-packets.pcapng",
        };
        let directory = self
            .session
            .as_ref()
            .and_then(|session| session.source.path())
            .and_then(Path::parent)
            .map(Path::to_path_buf)
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        let existing = if force_dialog || scope != ExportScope::EntireSession {
            None
        } else if let Some(session) = &self.live_session {
            session.save_destination.clone()
        } else {
            self.session
                .as_ref()
                .filter(|session| session.recovery_source.is_none())
                .and_then(|session| match &session.source {
                    SessionSource::CaptureFile { path, format }
                        if capture_destination_format(path).as_ref() == Ok(format) =>
                    {
                        Some(path.clone())
                    }
                    _ => None,
                })
        };
        let selection = existing
            .is_none()
            .then(|| file_dialog::save(cx, &directory, suggested_name));
        let files = Arc::clone(&self.services.files);
        let source_store = Arc::clone(&source.store);
        cx.spawn(async move |this, cx| {
            let path = if let Some(path) = existing {
                path
            } else {
                let Some(selection) = selection else {
                    return;
                };
                match selection.await {
                    Ok(Some(path)) => path,
                    Ok(None) => return,
                    Err(error) => {
                        let _ = this.update(cx, |this, cx| {
                            this.report_error(error.to_string());
                            cx.notify();
                        });
                        return;
                    }
                }
            };
            let format = match capture_destination_format(&path) {
                Ok(format) => format,
                Err(message) => {
                    let _ = this.update(cx, |this, cx| {
                        this.report_error(message.to_owned());
                        cx.notify();
                    });
                    return;
                }
            };
            let save_path = path.clone();
            let save_format = format.clone();
            let cancellation = CancellationToken::default();
            let progress = Arc::new(Mutex::new(SaveProgress::default()));
            let operation = SaveOperation {
                cancellation: cancellation.clone(),
                progress: Arc::clone(&progress),
                total_packets: source.packet_count,
            };
            let started = this
                .update(cx, |this, cx| {
                    if !this.check_dialog_session(expected_session) {
                        cx.notify();
                        return false;
                    }
                    if this.save_operation.is_some() {
                        this.report_error(
                            "A save or export operation is already running".to_owned(),
                        );
                        cx.notify();
                        return false;
                    }
                    if this.live_session.as_ref().is_some_and(|session| {
                        (session.handle.is_some()
                            || session.decode_worker.is_some()
                            || scope != ExportScope::EntireSession)
                            && session
                                .recovery_path
                                .as_ref()
                                .is_some_and(|recovery| same_capture_path(recovery, &path))
                    }) {
                        this.report_error(
                            "Choose a destination outside the active recovery file".to_owned(),
                        );
                        cx.notify();
                        return false;
                    }
                    if this.session.as_ref().is_some_and(|session| {
                        (session.recovery_truncated || scope != ExportScope::EntireSession)
                            && session
                                .recovery_source
                                .as_ref()
                                .is_some_and(|original| same_capture_path(original, &path))
                    }) {
                        this.report_error(
                            "Choose a different file to preserve the original recovery capture"
                                .to_owned(),
                        );
                        cx.notify();
                        return false;
                    }
                    this.save_operation = Some(operation);
                    this.startup_error = None;
                    this.status_message = "Preparing capture export".to_owned();
                    cx.notify();
                    true
                })
                .unwrap_or(false);
            if !started {
                return;
            }
            let (result, generation) = cx
                .background_executor()
                .spawn(async move {
                    let (metadata, mut records) = source.store.snapshot_records();
                    let generation = metadata.generation;
                    if let Some(included) = &source.included {
                        records.retain(|record| included.contains(&record.id));
                    }
                    if records.is_empty()
                        || source
                            .included
                            .as_ref()
                            .is_some_and(|ids| ids.len() != records.len())
                    {
                        return (
                            Err(CaptureFileError::Malformed(
                                "the requested packets are no longer retained",
                            )),
                            generation,
                        );
                    }
                    let result = files.save(
                        &save_path,
                        save_format,
                        records,
                        &cancellation,
                        &mut |current| *progress.lock() = current,
                    );
                    (result, generation)
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.save_operation = None;
                match result {
                    Ok(()) => {
                        if scope == ExportScope::EntireSession {
                            if let Some(session) = &mut this.live_session {
                                session.mark_saved(&source_store, generation, &path);
                            }
                            if let Some(session) = &mut this.session
                                && Arc::ptr_eq(&session.store, &source_store)
                            {
                                if let Some(recovery) = session.recovery_source.take()
                                    && !session.recovery_truncated
                                {
                                    remove_recovery_after_save(&recovery, &path);
                                }
                                session.recovery_truncated = false;
                                session.source = SessionSource::CaptureFile {
                                    path: path.clone(),
                                    format,
                                };
                            }
                        }
                        this.startup_error = None;
                        this.status_message = format!("Saved {}", path.display());
                        this.remember_recent_file(path);
                    }
                    Err(CaptureFileError::Cancelled) => {
                        this.startup_error = None;
                        this.status_message = "Save or export cancelled".to_owned();
                    }
                    Err(error) => this.report_error(error.to_string()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn cancel_save(&mut self) {
        if let Some(operation) = &self.save_operation {
            operation.cancellation.cancel();
            self.status_message = "Cancelling save or export…".to_owned();
        }
    }

    pub(super) fn cancel_load(&mut self) {
        if let Some(operation) = &self.load_operation {
            operation.cancellation.cancel();
            self.status_message = "Cancelling capture open…".to_owned();
        }
    }
}

pub(super) fn capture_destination_format(path: &Path) -> Result<CaptureFileFormat, &'static str> {
    match path.extension().and_then(|extension| extension.to_str()) {
        Some(extension) if extension.eq_ignore_ascii_case("pcap") => Ok(CaptureFileFormat::Pcap),
        Some(extension) if extension.eq_ignore_ascii_case("pcapng") => {
            Ok(CaptureFileFormat::PcapNg)
        }
        _ => Err("Choose a filename ending in .pcap or .pcapng. The destination was not changed."),
    }
}

#[cfg(test)]
pub(super) fn records_for_scope(
    store: &PacketStore,
    view: &CaptureSessionViewState,
    scope: ExportScope,
) -> (Vec<PacketRecord>, u64) {
    let snapshot = store.snapshot();
    let included = match scope {
        ExportScope::EntireSession => None,
        ExportScope::DisplayedPackets => Some(
            view.visible_packet_ids
                .read()
                .iter()
                .copied()
                .collect::<BTreeSet<_>>(),
        ),
        ExportScope::SelectedPackets => Some(view.selected_packets.clone()),
    };
    let records = snapshot
        .records
        .iter()
        .filter(|record| included.as_ref().is_none_or(|ids| ids.contains(&record.id)))
        .cloned()
        .collect();
    (records, snapshot.generation)
}
