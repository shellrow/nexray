use super::packet_list::PacketTableRow;
use super::services::DefaultSessionService;
use super::settings::open_regular_file;
use super::{SessionService, packet_index};
use nexray_analysis::flow::FlowAggregator;
use nexray_analysis::stats::StatisticsAggregator;
use nexray_analysis::store::PacketStore;
use nexray_core::{
    ByteRange, CancellationToken, CaptureFileFormat, CaptureSessionId, PacketDetailNode, PacketId,
    PacketRecord, RetentionPolicy,
};
use nexray_file::{CaptureFileError, CaptureReader};
use nexray_filter::{CompiledFilter, FilterError, compile};
use nexray_packet::{decode_details, decode_packet};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, VecDeque};
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum FollowMode {
    #[default]
    FollowingTail,
    PausedByUser,
    PausedForInspection,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum AnalysisTab {
    #[default]
    Packets,
    Conversations,
    Endpoints,
    Statistics,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum StatisticsScope {
    #[default]
    AllPackets,
    DisplayedPackets,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SessionSource {
    Live {
        interface: String,
    },
    CaptureFile {
        path: PathBuf,
        format: CaptureFileFormat,
    },
}

impl SessionSource {
    pub fn path(&self) -> Option<&Path> {
        match self {
            Self::Live { .. } => None,
            Self::CaptureFile { path, .. } => Some(path),
        }
    }

    pub fn label(&self) -> String {
        match self {
            Self::Live { interface } => interface.clone(),
            Self::CaptureFile { path, .. } => path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("Capture")
                .to_owned(),
        }
    }
}

#[derive(Debug)]
pub struct CaptureSessionViewState {
    pub session_id: CaptureSessionId,
    pub selected_packet: Option<PacketId>,
    pub selection_anchor: Option<PacketId>,
    pub selected_packets: BTreeSet<PacketId>,
    pub display_filter_text: String,
    pub applied_filter: Option<CompiledFilter>,
    pub visible_packet_ids: Arc<RwLock<VecDeque<PacketId>>>,
    pub active_analysis_tab: AnalysisTab,
    pub statistics_scope: StatisticsScope,
    pub follow_mode: FollowMode,
    pub expanded_detail_nodes: BTreeSet<u64>,
    pub selected_detail_node: Option<u64>,
    pub highlighted_bytes: Option<ByteRange>,
}
impl CaptureSessionViewState {
    pub fn new(session_id: CaptureSessionId, packet_ids: Arc<[PacketId]>) -> Self {
        Self {
            session_id,
            selected_packet: None,
            selection_anchor: None,
            selected_packets: BTreeSet::new(),
            display_filter_text: String::new(),
            applied_filter: None,
            visible_packet_ids: Arc::new(RwLock::new(packet_ids.iter().copied().collect())),
            active_analysis_tab: AnalysisTab::Packets,
            statistics_scope: StatisticsScope::AllPackets,
            follow_mode: FollowMode::FollowingTail,
            expanded_detail_nodes: BTreeSet::new(),
            selected_detail_node: None,
            highlighted_bytes: None,
        }
    }
    pub fn select(&mut self, id: PacketId) {
        self.selected_packet = Some(id);
        self.selection_anchor = Some(id);
        self.selected_packets.clear();
        self.selected_packets.insert(id);
        self.selected_detail_node = None;
        self.highlighted_bytes = None;
    }
    pub fn select_with_intent(&mut self, id: PacketId, extend: bool, toggle: bool) {
        if extend && let Some(anchor) = self.selection_anchor {
            let ids = self.visible_packet_ids.read();
            if let (Some(anchor_index), Some(target_index)) =
                (packet_index(&ids, anchor), packet_index(&ids, id))
            {
                let (start, end) = if anchor_index <= target_index {
                    (anchor_index, target_index)
                } else {
                    (target_index, anchor_index)
                };
                self.selected_packets = ids.range(start..=end).copied().collect();
                self.selected_packet = Some(id);
            } else {
                drop(ids);
                self.select(id);
                return;
            }
        } else if toggle {
            if !self.selected_packets.remove(&id) {
                self.selected_packets.insert(id);
            }
            self.selected_packet = self
                .selected_packets
                .contains(&id)
                .then_some(id)
                .or_else(|| self.selected_packets.last().copied());
            self.selection_anchor = self.selected_packet;
        } else {
            self.select(id);
            return;
        }
        self.selected_detail_node = None;
        self.highlighted_bytes = None;
    }
    pub fn apply_filter(&mut self, source: &str, store: &PacketStore) -> Result<(), FilterError> {
        let compiled = compile(source)?;
        *self.visible_packet_ids.write() = store
            .snapshot()
            .records
            .iter()
            .filter(|packet| compiled.matches(packet))
            .map(|packet| packet.id)
            .collect();
        self.display_filter_text = source.to_owned();
        self.applied_filter = Some(compiled);
        self.reconcile_selection();
        Ok(())
    }

    pub(super) fn reconcile_selection(&mut self) {
        let visible = self.visible_packet_ids.read();
        if self.selected_packets.is_empty()
            && self.selected_packet.is_none()
            && self.selection_anchor.is_none()
        {
            return;
        }
        let visible = visible.iter().copied().collect::<BTreeSet<_>>();
        self.selected_packets.retain(|id| visible.contains(id));
        if self
            .selected_packet
            .is_some_and(|id| !visible.contains(&id))
        {
            self.selected_packet = None;
            self.selected_detail_node = None;
            self.highlighted_bytes = None;
        }
        if self
            .selection_anchor
            .is_some_and(|id| !visible.contains(&id))
        {
            self.selection_anchor = None;
        }
    }
    pub fn clear_filter(&mut self, store: &PacketStore) {
        self.display_filter_text.clear();
        self.applied_filter = None;
        *self.visible_packet_ids.write() = store.snapshot().packet_ids().iter().copied().collect();
    }
}

#[derive(Debug)]
pub struct SessionAnalysis {
    pub(super) view: CaptureSessionViewState,
    pub(super) table_rows: Arc<RwLock<VecDeque<PacketTableRow>>>,
    pub(super) filtered_statistics: Option<StatisticsAggregator>,
    pub(super) filtered_flows: Option<FlowAggregator>,
    pub(super) detail_cache: Option<(PacketId, Arc<[PacketDetailNode]>)>,
    pub(super) expanded_detail_types: BTreeSet<String>,
}

impl SessionAnalysis {
    pub(super) fn new(
        view: CaptureSessionViewState,
        table_rows: Arc<RwLock<VecDeque<PacketTableRow>>>,
    ) -> Self {
        Self {
            view,
            table_rows,
            filtered_statistics: None,
            filtered_flows: None,
            detail_cache: None,
            expanded_detail_types: BTreeSet::new(),
        }
    }

    pub(super) fn refresh_detail_cache(&mut self, store: &PacketStore) {
        self.view.expanded_detail_nodes.clear();
        self.detail_cache = self
            .view
            .selected_packet
            .and_then(|id| store.get(id).map(|packet| (id, decode_details(&packet))));
    }
}

#[derive(Debug)]
pub struct SessionModel {
    pub store: Arc<PacketStore>,
    pub flows: FlowAggregator,
    pub statistics: StatisticsAggregator,
    pub source: SessionSource,
    pub(super) analysis: SessionAnalysis,
    pub(super) recovery_source: Option<PathBuf>,
    pub(super) recovery_truncated: bool,
}

impl Deref for SessionModel {
    type Target = SessionAnalysis;

    fn deref(&self) -> &Self::Target {
        &self.analysis
    }
}

impl DerefMut for SessionModel {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.analysis
    }
}
impl SessionModel {
    pub fn open(path: &Path, retention: RetentionPolicy) -> Result<Self, CaptureFileError> {
        Self::open_cancellable(
            path,
            retention,
            &CancellationToken::default(),
            &mut |_, _, _| {},
            &DefaultSessionService,
        )
    }

    pub(super) fn open_cancellable(
        path: &Path,
        retention: RetentionPolicy,
        cancellation: &CancellationToken,
        progress: &mut dyn FnMut(u64, u64, &PacketRecord),
        sessions: &dyn SessionService,
    ) -> Result<Self, CaptureFileError> {
        Self::open_with_recovery(path, retention, cancellation, progress, sessions, false)
    }

    pub(super) fn open_with_recovery(
        path: &Path,
        retention: RetentionPolicy,
        cancellation: &CancellationToken,
        progress: &mut dyn FnMut(u64, u64, &PacketRecord),
        sessions: &dyn SessionService,
        recover_truncated_tail: bool,
    ) -> Result<Self, CaptureFileError> {
        let file = open_regular_file(path)?;
        if recover_truncated_tail {
            file.try_lock_shared().map_err(|error| {
                std::io::Error::other(format!("recovery capture is active: {error}"))
            })?;
        }
        let mut reader = CaptureReader::new(file)?;
        let mut recovery_truncated = false;
        let format = reader.format();
        let store = Arc::new(PacketStore::new(retention));
        let mut flows = FlowAggregator::new();
        let mut statistics = StatisticsAggregator::new(1_000_000_000)
            .ok_or(CaptureFileError::Malformed("invalid statistics bucket"))?;
        let mut next_id = 1_u64;
        let mut loaded_bytes = 0_u64;
        let mut ids = Vec::new();
        let mut table_rows = VecDeque::new();
        let mut capture_start = None;
        loop {
            if cancellation.is_cancelled() {
                return Err(CaptureFileError::Cancelled);
            }
            let ingress = match reader.next_packet_cancellable(cancellation) {
                Ok(Some(ingress)) => ingress,
                Ok(None) => break,
                Err(error)
                    if recover_truncated_tail
                        && error.is_truncated_record()
                        && !store.is_empty() =>
                {
                    recovery_truncated = true;
                    break;
                }
                Err(error) => return Err(error),
            };
            let mut packet = decode_packet(
                PacketId(next_id),
                ingress.timestamp,
                ingress.original_len,
                ingress.bytes,
            );
            packet.source_interface = ingress.source_interface;
            packet.source_timestamp_resolution = ingress.source_timestamp_resolution;
            packet.pcapng = ingress.pcapng;
            next_id = next_id.saturating_add(1);
            flows.observe(&packet);
            statistics.observe(&packet);
            loaded_bytes = loaded_bytes.saturating_add(u64::from(packet.captured_len));
            progress(next_id.saturating_sub(1), loaded_bytes, &packet);
            ids.push(packet.id);
            let start = *capture_start.get_or_insert(packet.timestamp.unix_nanos);
            table_rows.push_back(PacketTableRow::from_packet(&packet, start));
            let outcome = store.append(packet);
            if !outcome.retained || outcome.evicted_packets != 0 {
                return Err(CaptureFileError::Malformed(
                    "capture exceeds the import memory budget; split the file before opening",
                ));
            }
        }
        let view = sessions.create_view(CaptureSessionId::new(), ids.into());
        Ok(Self {
            store,
            flows,
            statistics,
            source: SessionSource::CaptureFile {
                path: path.to_path_buf(),
                format,
            },
            analysis: SessionAnalysis::new(view, Arc::new(RwLock::new(table_rows))),
            recovery_source: None,
            recovery_truncated,
        })
    }
}
