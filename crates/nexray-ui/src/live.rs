use super::packet_list::{PacketTableRow, format_relative_time, packet_rows_with_time};
use super::recovery::{create_recovery_writer, remove_recovery_after_save};
use super::{
    LiveCaptureService, PacketColumn, SessionAnalysis, SessionService, SessionSource,
    TimeDisplayMode,
};
use nexray_analysis::flow::FlowAggregator;
use nexray_analysis::stats::StatisticsAggregator;
use nexray_analysis::store::PacketStore;
use nexray_capture::{CaptureConfig, CaptureError, CaptureHandle};
use nexray_core::{
    CaptureCounters, CaptureSessionId, PacketId, PacketParseStatus, PacketRecord, RetentionPolicy,
};
use nexray_packet::decode_packet;
use parking_lot::{Mutex, RwLock};
use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[derive(Eq, PartialEq)]
pub(super) struct LivePresentationStatus {
    state: nexray_core::CaptureState,
    counters: CaptureCounters,
    pub(super) rates: (u64, u64),
    recovery_warning: Option<String>,
}

pub(super) struct LiveSessionModel {
    pub(super) store: Arc<PacketStore>,
    pub(super) flows: Arc<Mutex<FlowAggregator>>,
    pub(super) statistics: Arc<Mutex<StatisticsAggregator>>,
    pub(super) handle: Option<CaptureHandle>,
    pub(super) decode_worker: Option<JoinHandle<()>>,
    pub(super) source: SessionSource,
    pub(super) final_counters: CaptureCounters,
    pub(super) saved_generation: Option<u64>,
    pub(super) save_destination: Option<PathBuf>,
    pub(super) recovery_path: Option<PathBuf>,
    pub(super) recovery_warning: Arc<Mutex<Option<String>>>,
    pub(super) presented_generation: u64,
    pub(super) analysis: SessionAnalysis,
    pub(super) capture_start: Option<i128>,
    pub(super) started_at: Option<Instant>,
    pub(super) capture_elapsed: Duration,
}

impl Deref for LiveSessionModel {
    type Target = SessionAnalysis;

    fn deref(&self) -> &Self::Target {
        &self.analysis
    }
}

impl DerefMut for LiveSessionModel {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.analysis
    }
}

impl LiveSessionModel {
    pub(super) fn start(
        interface: &str,
        promiscuous: bool,
        snapshot_length: u32,
        retention: RetentionPolicy,
        capture: &dyn LiveCaptureService,
        sessions: &dyn SessionService,
    ) -> Result<Self, CaptureError> {
        let session_id = CaptureSessionId::new();
        let mut config =
            CaptureConfig::for_interface(nexray_core::InterfaceId(Arc::from(interface)));
        config.promiscuous = promiscuous;
        config.snapshot_length = snapshot_length;
        config.retention = retention;
        let handle = capture.start(config)?;
        let recovery_warning = Arc::new(Mutex::new(None));
        let (recovery_path, mut recovery_writer) = match create_recovery_writer(session_id) {
            Ok((path, writer)) => {
                if writer.is_none() {
                    *recovery_warning.lock() = Some("Recovery storage is unavailable".to_owned());
                }
                (path, writer)
            }
            Err(error) => {
                *recovery_warning.lock() = Some(format!("Recovery is unavailable: {error}"));
                (None, None)
            }
        };
        let worker_recovery_warning = Arc::clone(&recovery_warning);
        let accounting = handle.accounting();
        let receiver = handle.receiver.clone();
        let store = Arc::new(PacketStore::new(retention));
        let flows = Arc::new(Mutex::new(FlowAggregator::new()));
        let statistics = Arc::new(Mutex::new(
            StatisticsAggregator::new(1_000_000_000)
                .ok_or(CaptureError::InvalidConfig("invalid statistics bucket"))?,
        ));
        let worker_store = Arc::clone(&store);
        let worker_flows = Arc::clone(&flows);
        let worker_statistics = Arc::clone(&statistics);
        let decode_worker = std::thread::Builder::new()
            .name("nexray-decode".to_owned())
            .spawn(move || {
                let mut next_id = 1_u64;
                loop {
                    match receiver.recv_timeout(Duration::from_millis(100)) {
                        Ok(raw) => {
                            let packet = decode_packet(
                                PacketId(next_id),
                                raw.timestamp,
                                raw.original_len,
                                raw.bytes,
                            );
                            next_id = next_id.saturating_add(1);
                            worker_flows.lock().observe(&packet);
                            worker_statistics.lock().observe(&packet);
                            if let Some(writer) = &mut recovery_writer
                                && let Err(error) = writer.write_packet(&packet)
                            {
                                *worker_recovery_warning.lock() =
                                    Some(format!("Recovery stopped: {error}"));
                                recovery_writer = None;
                            }
                            let parse_failed = matches!(
                                packet.parse_status,
                                PacketParseStatus::Malformed(_) | PacketParseStatus::Truncated(_)
                            );
                            let outcome = worker_store.append(packet);
                            accounting.record_decode(
                                outcome.retained,
                                outcome.evicted_packets,
                                parse_failed,
                            );
                        }
                        Err(crossbeam_channel::RecvTimeoutError::Timeout) => {
                            if let Some(writer) = &mut recovery_writer
                                && let Err(error) = writer.flush()
                            {
                                *worker_recovery_warning.lock() =
                                    Some(format!("Recovery stopped: {error}"));
                                recovery_writer = None;
                            }
                        }
                        Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                    }
                }
                if let Some(writer) = &mut recovery_writer
                    && let Err(error) = writer.flush()
                {
                    *worker_recovery_warning.lock() =
                        Some(format!("Recovery flush failed: {error}"));
                }
            })
            .map_err(CaptureError::WorkerStart)?;
        Ok(Self {
            store,
            flows,
            statistics,
            handle: Some(handle),
            decode_worker: Some(decode_worker),
            source: SessionSource::Live {
                interface: interface.to_owned(),
            },
            final_counters: CaptureCounters::default(),
            saved_generation: None,
            save_destination: None,
            recovery_path,
            recovery_warning,
            presented_generation: 0,
            analysis: SessionAnalysis::new(
                sessions.create_view(session_id, Arc::from([])),
                Arc::new(RwLock::new(VecDeque::new())),
            ),
            capture_start: None,
            started_at: Some(Instant::now()),
            capture_elapsed: Duration::ZERO,
        })
    }

    pub(super) fn refresh(&mut self, time_mode: TimeDisplayMode) {
        let changes = self.store.changes_since(self.presented_generation);
        if changes.generation == self.presented_generation {
            return;
        }
        self.presented_generation = changes.generation;
        if changes.reset {
            self.rebuild_presentation(&changes.records, time_mode);
            return;
        }

        if self.capture_start.is_none() {
            self.capture_start = changes
                .records
                .first()
                .map(|packet| packet.timestamp.unix_nanos);
        }
        let capture_start = self.capture_start.unwrap_or(0);
        let first_retained = changes.first_packet_id;
        let SessionAnalysis {
            view,
            table_rows,
            filtered_statistics,
            filtered_flows,
            ..
        } = &mut self.analysis;
        let mut visible = view.visible_packet_ids.write();
        let mut rows = table_rows.write();
        if let Some(first_retained) = first_retained {
            if view.applied_filter.is_some()
                && visible.front().is_some_and(|id| *id < first_retained)
            {
                // Cumulative aggregates cannot subtract TCP history safely. Expire
                // them instead of presenting evicted packets as displayed data.
                *filtered_statistics = None;
                *filtered_flows = None;
            }
            view.selected_packets.retain(|id| *id >= first_retained);
            if view.selected_packet.is_some_and(|id| id < first_retained) {
                view.selected_packet = None;
                view.highlighted_bytes = None;
            }
            while visible.front().is_some_and(|id| *id < first_retained) {
                visible.pop_front();
            }
            if view.selection_anchor.is_some_and(|id| id < first_retained) {
                view.selection_anchor = None;
            }
            while rows.front().is_some_and(|row| row.id < first_retained) {
                rows.pop_front();
            }
            if time_mode == TimeDisplayMode::Delta
                && let Some(row) = rows.front_mut()
            {
                row.cells[PacketColumn::Time.index()] = format_relative_time(0);
            }
        }
        for packet in changes.records.iter() {
            if view
                .applied_filter
                .as_ref()
                .is_none_or(|filter| filter.matches(packet))
            {
                if let Some(statistics) = filtered_statistics.as_mut() {
                    statistics.observe(packet);
                }
                if let Some(flows) = filtered_flows.as_mut() {
                    flows.observe(packet);
                }
                let previous = rows.back().map(|row| row.timestamp_unix_nanos);
                visible.push_back(packet.id);
                rows.push_back(PacketTableRow::from_packet_with_time(
                    packet,
                    capture_start,
                    previous,
                    time_mode,
                ));
            }
        }
    }

    pub(super) fn rebuild_presentation(
        &mut self,
        records: &[PacketRecord],
        time_mode: TimeDisplayMode,
    ) {
        let retained_ids = records
            .iter()
            .map(|packet| packet.id)
            .collect::<BTreeSet<_>>();
        self.view
            .selected_packets
            .retain(|id| retained_ids.contains(id));
        if self
            .view
            .selected_packet
            .is_some_and(|id| !retained_ids.contains(&id))
        {
            self.view.selected_packet = None;
            self.view.highlighted_bytes = None;
        }
        let filtered = records
            .iter()
            .filter(|packet| {
                self.view
                    .applied_filter
                    .as_ref()
                    .is_none_or(|filter| filter.matches(packet))
            })
            .collect::<Vec<_>>();
        if self.view.applied_filter.is_some()
            && let Some(mut statistics) = StatisticsAggregator::new(1_000_000_000)
        {
            let mut flows = FlowAggregator::new();
            for packet in &filtered {
                statistics.observe(packet);
                flows.observe(packet);
            }
            self.filtered_statistics = Some(statistics);
            self.filtered_flows = Some(flows);
        }
        *self.view.visible_packet_ids.write() = filtered.iter().map(|packet| packet.id).collect();
        self.view.reconcile_selection();
        if self.capture_start.is_none() {
            self.capture_start = records.first().map(|packet| packet.timestamp.unix_nanos);
        }
        let capture_start = self.capture_start.unwrap_or(0);
        *self.table_rows.write() = packet_rows_with_time(filtered, capture_start, time_mode);
    }

    #[cfg(test)]
    pub(super) fn refresh_presentation(&mut self, time_mode: TimeDisplayMode) {
        let snapshot = self.store.snapshot();
        self.presented_generation = snapshot.generation;
        self.rebuild_presentation(&snapshot.records, time_mode);
    }

    pub(super) fn stop(&mut self) -> Result<(), CaptureError> {
        if self.handle.is_none() && self.decode_worker.is_none() {
            return Ok(());
        }
        if let Some(started_at) = self.started_at.take() {
            self.capture_elapsed = self.capture_elapsed.saturating_add(started_at.elapsed());
        }
        let capture_result = self.handle.as_mut().map_or(Ok(()), CaptureHandle::stop);
        let decode_panicked = self
            .decode_worker
            .take()
            .is_some_and(|worker| worker.join().is_err());
        if let Some(handle) = self.handle.take() {
            self.final_counters = handle.counters();
        }
        capture_result?;
        if decode_panicked {
            return Err(CaptureError::WorkerPanicked);
        }
        if !self.is_dirty()
            && let Some(path) = self.recovery_path.take()
        {
            if let Some(destination) = &self.save_destination {
                remove_recovery_after_save(&path, destination);
            } else {
                let _ = fs::remove_file(path);
            }
        }
        Ok(())
    }

    pub(super) fn counters(&self) -> CaptureCounters {
        self.handle
            .as_ref()
            .map(CaptureHandle::counters)
            .unwrap_or(self.final_counters)
    }

    pub(super) fn is_running(&self) -> bool {
        matches!(
            self.handle.as_ref().map(CaptureHandle::state),
            Some(nexray_core::CaptureState::Starting | nexray_core::CaptureState::Running)
        )
    }

    pub(super) fn state(&self) -> nexray_core::CaptureState {
        self.handle
            .as_ref()
            .map_or(nexray_core::CaptureState::Stopped, CaptureHandle::state)
    }

    pub(super) fn average_rates(&self) -> (u64, u64) {
        let elapsed = self
            .started_at
            .map_or(self.capture_elapsed, |started_at| {
                self.capture_elapsed.saturating_add(started_at.elapsed())
            })
            .as_secs()
            .max(1);
        let counters = self.counters();
        (
            counters.packets_received / elapsed,
            counters.bytes_received / elapsed,
        )
    }

    pub(super) fn presentation_status(&self) -> LivePresentationStatus {
        LivePresentationStatus {
            state: self.state(),
            counters: self.counters(),
            rates: self.average_rates(),
            recovery_warning: self.recovery_warning.lock().clone(),
        }
    }

    pub(super) fn mark_saved(
        &mut self,
        source: &Arc<PacketStore>,
        generation: u64,
        path: &Path,
    ) -> bool {
        if !Arc::ptr_eq(&self.store, source) {
            return false;
        }
        self.saved_generation = Some(generation);
        self.save_destination = Some(path.to_path_buf());
        // A failed capture can still have queued packets being decoded. Only
        // joined workers establish that the saved generation is final.
        if !self.needs_discard_confirmation()
            && let Some(recovery) = self.recovery_path.take()
        {
            remove_recovery_after_save(&recovery, path);
        }
        true
    }

    // A saved generation can become stale while a dialog or file load is pending.
    pub(super) fn needs_discard_confirmation(&self) -> bool {
        self.handle.is_some() || self.decode_worker.is_some() || self.is_dirty()
    }

    pub(super) fn is_dirty(&self) -> bool {
        let generation = self.store.metadata().generation;
        generation > 0 && self.saved_generation != Some(generation)
    }

    pub(super) fn discard_recovery(&mut self) {
        // Close the writer before unlinking, including on Windows.
        if (self.handle.is_some() || self.decode_worker.is_some()) && self.stop().is_err() {
            return;
        }
        if let Some(path) = self.recovery_path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

impl Drop for LiveSessionModel {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
