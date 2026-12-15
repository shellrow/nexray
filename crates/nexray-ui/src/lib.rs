//! Native packet-analysis UI, session management, settings, and recovery.

#[cfg(not(target_os = "macos"))]
mod desktop_menu;
#[cfg(target_os = "linux")]
mod window_chrome;
#[cfg(target_os = "windows")]
mod windows_titlebar;

mod file_dialog;
mod text_input;

mod theme;
use theme::night_theme;

#[cfg(test)]
mod review_tests;

mod analysis_layout;
use analysis_layout::{
    CompactTable, TABLE_HEADER_HEIGHT, TABLE_ROW_HEIGHT, horizontal_table, statistics_chart,
};

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Local, Utc};
use directories::ProjectDirs;
use gpui::prelude::FluentBuilder as _;
use gpui::{
    AnyElement, AppContext as _, ClipboardItem, Context, Entity, Focusable as _,
    InteractiveElement as _, IntoElement, KeyDownEvent, ParentElement as _, PromptLevel, Render,
    ScrollDelta, ScrollStrategy, ScrollWheelEvent, StatefulInteractiveElement as _, Styled as _,
    UniformListScrollHandle, WeakEntity, Window, actions, div, px,
};
use guic::components::SelectMenuWidth;
use guic::core::{AccessibilityElementExt as _, AccessibilityProps, Role};
use guic::prelude::{
    Button, ChartPoint, Checkbox, ComponentSize, DataColumn, DataRow, DataTable, DataTableState,
    Icon, IconName, InputNumber, Label, Paginator, Select, SelectItem, Separator, TextInput, Theme,
    ThemeContextExt as _, TreeNavigation, TreeNavigationOutcome, TreeNode, TreeView, VirtualList,
};
use nexray_capture::{
    CaptureCapabilities, CaptureConfig, CaptureController, CaptureError, CaptureHandle,
    NexrayInterface, capture_capabilities, discover_interfaces,
};
use nexray_core::{
    ByteRange, CancellationToken, CaptureCounters, CaptureFileFormat, CaptureSessionId,
    PacketDetailNode, PacketId, PacketParseStatus, PacketRecord, RetentionPolicy,
};
use nexray_file::{
    CaptureFileError, CaptureReader, PcapNgStreamWriter, SaveProgress, save_atomic_cancellable,
};
use nexray_filter::{CompiledFilter, FilterError, compile, scan_progressive};
use nexray_flow::{FlowAggregator, FlowRecord, TcpSequenceSummary};
use nexray_packet::{decode_details, decode_packet};
use nexray_stats::{StatisticsAggregator, StatisticsSnapshot};
use nexray_store::PacketStore;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use thiserror::Error;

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

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum ThemePreference {
    Light,
    Dark,
    #[default]
    System,
}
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UtilityView {
    Settings,
    Diagnostics,
    About,
    FilterHelp,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum TimeDisplayMode {
    #[default]
    Relative,
    Delta,
    Local,
    Utc,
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

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub theme: ThemePreference,
    pub promiscuous: bool,
    pub snapshot_length: u32,
    pub retention: RetentionPolicy,
    pub hex_bytes_per_row: usize,
    pub recent_files: Vec<PathBuf>,
    pub recent_filters: Vec<String>,
    pub protocol_colorization: bool,
    #[serde(default)]
    pub time_display_mode: TimeDisplayMode,
    #[serde(default)]
    pub window: Option<WindowPlacement>,
    pub inspector_height_percent: u8,
    pub packet_columns: PacketColumnSettings,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WindowPlacement {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PacketColumnSettings {
    pub number: u16,
    pub time: u16,
    pub source: u16,
    pub destination: u16,
    pub protocol: u16,
    pub length: u16,
    pub order: [PacketColumn; 7],
    pub visible: [bool; 7],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum PacketColumn {
    Number,
    Time,
    Source,
    Destination,
    Protocol,
    Length,
    Info,
}

impl PacketColumn {
    const fn index(self) -> usize {
        self as usize
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Number => "No.",
            Self::Time => "Time",
            Self::Source => "Source",
            Self::Destination => "Destination",
            Self::Protocol => "Protocol",
            Self::Length => "Length",
            Self::Info => "Info",
        }
    }
}

impl Default for PacketColumnSettings {
    fn default() -> Self {
        Self {
            number: 84,
            time: 150,
            source: 220,
            destination: 220,
            protocol: 110,
            length: 96,
            order: [
                PacketColumn::Number,
                PacketColumn::Time,
                PacketColumn::Source,
                PacketColumn::Destination,
                PacketColumn::Protocol,
                PacketColumn::Length,
                PacketColumn::Info,
            ],
            visible: [true; 7],
        }
    }
}

impl PacketColumnSettings {
    const fn width(self, column: PacketColumn) -> Option<u16> {
        match column {
            PacketColumn::Number => Some(self.number),
            PacketColumn::Time => Some(self.time),
            PacketColumn::Source => Some(self.source),
            PacketColumn::Destination => Some(self.destination),
            PacketColumn::Protocol => Some(self.protocol),
            PacketColumn::Length => Some(self.length),
            PacketColumn::Info => None,
        }
    }
}
impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: ThemePreference::System,
            promiscuous: true,
            snapshot_length: 262_144,
            retention: RetentionPolicy::default(),
            hex_bytes_per_row: 16,
            recent_files: Vec::new(),
            recent_filters: Vec::new(),
            protocol_colorization: true,
            time_display_mode: TimeDisplayMode::Relative,
            window: None,
            inspector_height_percent: 42,
            packet_columns: PacketColumnSettings::default(),
        }
    }
}

impl AppSettings {
    /// Reject unsafe or unusable persisted values before they reach the UI.
    pub fn validate(&self) -> Result<(), SettingsError> {
        let invalid = SettingsError::Invalid;
        if !(64 * 1024..=1024 * 1024).contains(&self.snapshot_length) {
            return Err(invalid("snapshot length must be between 64 KiB and 1 MiB"));
        }
        match self.retention {
            RetentionPolicy::MaxPackets(n) if !(1_000..=10_000_000).contains(&n) => {
                return Err(invalid(
                    "packet retention must be between 1,000 and 10,000,000",
                ));
            }
            RetentionPolicy::MaxBytes(n)
                if !(64 * 1024 * 1024..=8192 * 1024 * 1024).contains(&n) =>
            {
                return Err(invalid("byte retention must be between 64 MiB and 8 GiB"));
            }
            _ => {}
        }
        if !matches!(self.hex_bytes_per_row, 8 | 16 | 32)
            || !(25..=70).contains(&self.inspector_height_percent)
        {
            return Err(invalid("invalid inspector layout"));
        }
        if self.window.is_some_and(|w| {
            !(900..=16384).contains(&w.width)
                || !(600..=16384).contains(&w.height)
                || !(-65536..=65536).contains(&w.x)
                || !(-65536..=65536).contains(&w.y)
        }) {
            return Err(invalid("invalid window geometry"));
        }
        let columns = self.packet_columns;
        let mut seen = [false; 7];
        for column in columns.order {
            if std::mem::replace(&mut seen[column.index()], true) {
                return Err(invalid("packet column order must be a permutation"));
            }
            if columns
                .width(column)
                .is_some_and(|w| !(40..=1024).contains(&w))
            {
                return Err(invalid(
                    "packet column width must be between 40 and 1024 pixels",
                ));
            }
        }
        if !columns.visible.iter().any(|visible| *visible) {
            return Err(invalid("at least one packet column must be visible"));
        }
        if self.recent_files.len() > 12
            || self.recent_filters.len() > 20
            || self
                .recent_files
                .iter()
                .any(|p| p.as_os_str().is_empty() || p.as_os_str().len() > 4096)
            || self
                .recent_filters
                .iter()
                .any(|f| f.trim().is_empty() || f.len() > 64 * 1024)
        {
            return Err(invalid("invalid recent file or filter history"));
        }
        Ok(())
    }
}

fn system_is_dark(appearance: gpui::WindowAppearance) -> bool {
    matches!(
        appearance,
        gpui::WindowAppearance::Dark | gpui::WindowAppearance::VibrantDark
    )
}

fn apply_theme_preference(preference: ThemePreference, cx: &mut gpui::App) {
    let dark = match preference {
        ThemePreference::Dark => true,
        ThemePreference::Light => false,
        ThemePreference::System => system_is_dark(cx.window_appearance()),
    };
    cx.set_theme(if dark { night_theme() } else { Theme::light() });
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SettingsFile {
    pub schema_version: u32,
    pub settings: AppSettings,
}
impl Default for SettingsFile {
    fn default() -> Self {
        Self {
            schema_version: 1,
            settings: AppSettings::default(),
        }
    }
}

#[derive(Debug, Error)]
pub enum SettingsError {
    #[error("settings I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("settings data is invalid: {0}")]
    Json(#[from] serde_json::Error),
    #[error("settings schema {0} is not supported")]
    UnsupportedSchema(u64),
    #[error("settings structure is invalid: {0}")]
    Invalid(&'static str),
}
impl SettingsFile {
    pub fn load(path: &Path) -> Result<Self, SettingsError> {
        use std::io::Read as _;
        const MAX_SETTINGS_BYTES: u64 = 1024 * 1024;
        let mut bytes = Vec::new();
        open_regular_file(path)?
            .take(MAX_SETTINGS_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_SETTINGS_BYTES {
            return Err(SettingsError::Invalid("settings exceed the 1 MiB limit"));
        }
        let mut value: serde_json::Value = serde_json::from_slice(&bytes)?;
        let object = value
            .as_object_mut()
            .ok_or(SettingsError::Invalid("expected an object"))?;
        let schema = match object.get("schema_version") {
            None => 0,
            Some(value) => value.as_u64().ok_or(SettingsError::Invalid(
                "schema version must be an unsigned integer",
            ))?,
        };
        if schema > 1 {
            return Err(SettingsError::UnsupportedSchema(schema));
        }
        object.insert("schema_version".to_owned(), serde_json::Value::from(1));
        let settings: Self = serde_json::from_value(value)?;
        settings.settings.validate()?;
        Ok(settings)
    }
    pub fn save(&self, path: &Path) -> Result<(), SettingsError> {
        use std::io::Write as _;
        if self.schema_version > 1 {
            return Err(SettingsError::UnsupportedSchema(u64::from(
                self.schema_version,
            )));
        }
        self.settings.validate()?;
        match fs::metadata(path) {
            Ok(metadata) => require_regular_file(&metadata)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
        let bytes = serde_json::to_vec_pretty(self)?;
        if bytes.len() > 1024 * 1024 {
            return Err(SettingsError::Invalid("settings exceed the 1 MiB limit"));
        }
        temporary.write_all(&bytes)?;
        temporary.as_file().sync_all()?;
        temporary
            .persist(path)
            .map_err(|error| SettingsError::Io(error.error))?;
        Ok(())
    }
}

fn project_dirs() -> Option<ProjectDirs> {
    ProjectDirs::from("com", "foctal", "nexray")
}

// Builds before the first release used a different settings and recovery location.
fn prerelease_dirs() -> Option<ProjectDirs> {
    ProjectDirs::from("dev", "shellrow", "Nexray")
}

fn settings_path() -> Option<PathBuf> {
    project_dirs()
        .map(|directories| directories.config_dir().join("settings.json"))
        .filter(|path| path.is_absolute())
}

// Save to the current path even when reading settings from a pre-release build.
fn settings_read_path(current: &Path) -> PathBuf {
    if matches!(current.try_exists(), Ok(false))
        && let Some(previous) =
            prerelease_dirs().map(|dirs| dirs.config_dir().join("settings.json"))
        && previous.is_absolute()
        && previous != current
        && previous.is_file()
    {
        return previous;
    }
    current.to_owned()
}

// Check before opening special files, then check the actual descriptor as well.
// Nonblocking Unix opens also cover a regular file replaced by a FIFO mid-open.
fn open_regular_file(path: &Path) -> std::io::Result<fs::File> {
    require_regular_file(&fs::metadata(path)?)?;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    require_regular_file(&file.metadata()?)?;
    Ok(file)
}

fn require_regular_file(metadata: &fs::Metadata) -> std::io::Result<()> {
    if metadata.is_file() {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "expected a regular file",
        ))
    }
}

pub fn saved_window_placement() -> Option<WindowPlacement> {
    settings_path()
        .and_then(|path| SettingsFile::load(&settings_read_path(&path)).ok())
        .and_then(|settings| settings.settings.window)
        .filter(|window| window.width >= 900 && window.height >= 600)
}

fn load_settings_with_recovery(path: Option<&Path>) -> (SettingsFile, Option<String>) {
    let Some(path) = path else {
        return (SettingsFile::default(), None);
    };
    if matches!(path.try_exists(), Ok(false)) {
        return (SettingsFile::default(), None);
    }
    match SettingsFile::load(path) {
        Ok(settings) => (settings, None),
        Err(error) => {
            // A newer schema or a transient read failure is not corruption.
            if matches!(
                error,
                SettingsError::UnsupportedSchema(_) | SettingsError::Io(_)
            ) || !fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file())
            {
                return (
                    SettingsFile::default(),
                    Some(format!(
                        "Settings could not be loaded. Changes will not be saved: {error}"
                    )),
                );
            }
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos());
            let backup = path.with_extension(format!("corrupt-{timestamp}.json"));
            let warning = match fs::rename(path, &backup) {
                Ok(()) => format!(
                    "Settings were reset because they could not be loaded. The original file was backed up to {}: {error}",
                    backup.display()
                ),
                Err(backup_error) => format!(
                    "Settings were reset because they could not be loaded, and the original file could not be backed up: {error}; {backup_error}"
                ),
            };
            (SettingsFile::default(), Some(warning))
        }
    }
}

fn remember_recent<T: Eq + Clone>(items: &mut Vec<T>, value: T, limit: usize) {
    items.retain(|item| item != &value);
    items.insert(0, value);
    items.truncate(limit);
}

const fn supported(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

pub trait InterfaceService: Send + Sync {
    fn discover(&self) -> Vec<NexrayInterface>;
}

pub trait LiveCaptureService: Send + Sync {
    fn start(&self, config: CaptureConfig) -> Result<CaptureHandle, CaptureError>;
}

pub trait SettingsService: Send + Sync {
    fn load_with_recovery(&self, path: Option<&Path>) -> (SettingsFile, Option<String>);
    fn save(&self, settings: &SettingsFile, path: &Path) -> Result<(), SettingsError>;
}

pub trait SessionService: Send + Sync {
    fn create_view(
        &self,
        session_id: CaptureSessionId,
        packet_ids: Arc<[PacketId]>,
    ) -> CaptureSessionViewState;
}

pub trait CaptureFileService: Send + Sync {
    fn open(
        &self,
        path: &Path,
        retention: RetentionPolicy,
        cancellation: &CancellationToken,
        progress: &mut dyn FnMut(u64, u64, &PacketRecord),
        sessions: &dyn SessionService,
    ) -> Result<SessionModel, CaptureFileError>;

    fn save(
        &self,
        path: &Path,
        format: CaptureFileFormat,
        records: Vec<PacketRecord>,
        cancellation: &CancellationToken,
        progress: &mut dyn FnMut(SaveProgress),
    ) -> Result<(), CaptureFileError>;
}

#[derive(Default)]
struct NativeInterfaceService;
impl InterfaceService for NativeInterfaceService {
    fn discover(&self) -> Vec<NexrayInterface> {
        discover_interfaces()
    }
}

#[derive(Default)]
struct NativeLiveCaptureService;
impl LiveCaptureService for NativeLiveCaptureService {
    fn start(&self, config: CaptureConfig) -> Result<CaptureHandle, CaptureError> {
        CaptureController.start(config)
    }
}

#[derive(Default)]
struct JsonSettingsService;
impl SettingsService for JsonSettingsService {
    fn load_with_recovery(&self, path: Option<&Path>) -> (SettingsFile, Option<String>) {
        load_settings_with_recovery(path)
    }

    fn save(&self, settings: &SettingsFile, path: &Path) -> Result<(), SettingsError> {
        settings.save(path)
    }
}

#[derive(Default)]
struct DefaultSessionService;
impl SessionService for DefaultSessionService {
    fn create_view(
        &self,
        session_id: CaptureSessionId,
        packet_ids: Arc<[PacketId]>,
    ) -> CaptureSessionViewState {
        CaptureSessionViewState::new(session_id, packet_ids)
    }
}

#[derive(Default)]
struct NativeCaptureFileService;
impl CaptureFileService for NativeCaptureFileService {
    fn open(
        &self,
        path: &Path,
        retention: RetentionPolicy,
        cancellation: &CancellationToken,
        progress: &mut dyn FnMut(u64, u64, &PacketRecord),
        sessions: &dyn SessionService,
    ) -> Result<SessionModel, CaptureFileError> {
        SessionModel::open_cancellable(path, retention, cancellation, progress, sessions)
    }

    fn save(
        &self,
        path: &Path,
        format: CaptureFileFormat,
        records: Vec<PacketRecord>,
        cancellation: &CancellationToken,
        progress: &mut dyn FnMut(SaveProgress),
    ) -> Result<(), CaptureFileError> {
        save_atomic_cancellable(path, format, records, cancellation, progress)
    }
}

#[derive(Clone)]
pub struct AppServices {
    pub interfaces: Arc<dyn InterfaceService>,
    pub capture: Arc<dyn LiveCaptureService>,
    pub files: Arc<dyn CaptureFileService>,
    pub settings: Arc<dyn SettingsService>,
    pub sessions: Arc<dyn SessionService>,
}

impl Default for AppServices {
    fn default() -> Self {
        Self {
            interfaces: Arc::new(NativeInterfaceService),
            capture: Arc::new(NativeLiveCaptureService),
            files: Arc::new(NativeCaptureFileService),
            settings: Arc::new(JsonSettingsService),
            sessions: Arc::new(DefaultSessionService),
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
            if let (Some(anchor_index), Some(target_index)) = (
                ids.iter().position(|candidate| *candidate == anchor),
                ids.iter().position(|candidate| *candidate == id),
            ) {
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

    fn reconcile_selection(&mut self) {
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
    view: CaptureSessionViewState,
    table_rows: Arc<RwLock<VecDeque<PacketTableRow>>>,
    filtered_statistics: Option<StatisticsAggregator>,
    filtered_flows: Option<FlowAggregator>,
    detail_cache: Option<(PacketId, Arc<[PacketDetailNode]>)>,
    expanded_detail_types: BTreeSet<String>,
}

impl SessionAnalysis {
    fn new(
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

    fn refresh_detail_cache(&mut self, store: &PacketStore) {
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
    analysis: SessionAnalysis,
    recovery_source: Option<PathBuf>,
    recovery_truncated: bool,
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

    fn open_cancellable(
        path: &Path,
        retention: RetentionPolicy,
        cancellation: &CancellationToken,
        progress: &mut dyn FnMut(u64, u64, &PacketRecord),
        sessions: &dyn SessionService,
    ) -> Result<Self, CaptureFileError> {
        Self::open_with_recovery(path, retention, cancellation, progress, sessions, false)
    }

    fn open_with_recovery(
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

const MAX_RECOVERY_BYTES: u64 = 256 * 1024 * 1024;

struct RecoveryFile {
    file: fs::File,
    remaining: u64,
}

impl std::io::Write for RecoveryFile {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() as u64 > self.remaining {
            return Err(std::io::Error::other(
                "recovery capture reached its 256 MiB disk limit",
            ));
        }
        let written = std::io::Write::write(&mut self.file, bytes)?;
        self.remaining -= written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::io::Write::flush(&mut self.file)
    }
}

type RecoveryWriter = PcapNgStreamWriter<RecoveryFile>;

fn recovery_directory() -> Option<PathBuf> {
    project_dirs()
        .map(|directories| directories.data_local_dir().join("recovery"))
        .filter(|path| path.is_absolute())
}

fn create_recovery_writer(
    session_id: CaptureSessionId,
) -> Result<(Option<PathBuf>, Option<RecoveryWriter>), CaptureFileError> {
    let Some(directory) = recovery_directory() else {
        return Ok((None, None));
    };
    create_recovery_writer_in(&directory, session_id)
}

fn create_recovery_writer_in(
    directory: &Path,
    session_id: CaptureSessionId,
) -> Result<(Option<PathBuf>, Option<RecoveryWriter>), CaptureFileError> {
    fs::create_dir_all(directory)?;
    let mut gate_options = fs::OpenOptions::new();
    gate_options
        .read(true)
        .write(true)
        .create(true)
        .truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        gate_options.mode(0o600).custom_flags(libc::O_NONBLOCK);
    }
    let gate_path = directory.join(".recovery.lock");
    match fs::metadata(&gate_path) {
        Ok(metadata) => require_regular_file(&metadata)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let gate = gate_options.open(gate_path)?;
    require_regular_file(&gate.metadata()?)?;
    gate.try_lock()
        .map_err(|error| std::io::Error::other(format!("recovery directory is busy: {error}")))?;
    let (count, bytes) =
        fs::read_dir(directory)?.try_fold((0_u64, 0_u64), |(count, bytes), entry| {
            let entry = entry?;
            if entry.file_name() == ".recovery.lock" {
                return Ok((count, bytes));
            }
            let metadata = entry.metadata()?;
            Ok::<_, std::io::Error>((
                count.saturating_add(1),
                bytes.saturating_add(metadata.len()),
            ))
        })?;
    if count >= 4 || bytes > 3 * MAX_RECOVERY_BYTES {
        return Err(CaptureFileError::Io(std::io::Error::other(
            "recovery storage limit reached; save or remove old recovery captures before starting a new session",
        )));
    }
    let remaining = MAX_RECOVERY_BYTES.min(1024 * 1024 * 1024 - bytes);
    let path = directory.join(format!("{}.pcapng", session_id.0));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let file = options.open(&path)?;
    file.try_lock()
        .map_err(|error| std::io::Error::other(format!("recovery file is busy: {error}")))?;
    let writer = PcapNgStreamWriter::new(RecoveryFile { file, remaining })?;
    Ok((Some(path), Some(writer)))
}

fn discover_recovery_files() -> Vec<PathBuf> {
    let Some(directory) = recovery_directory() else {
        return Vec::new();
    };
    let mut files = discover_recovery_files_in(&directory);
    if let Some(previous) = prerelease_dirs().map(|dirs| dirs.data_local_dir().join("recovery"))
        && previous.is_absolute()
        && previous != directory
    {
        files.extend(discover_recovery_files_in(&previous));
    }
    files
}

fn discover_recovery_files_in(directory: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut paths = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "pcapng")
        })
        .filter(|path| {
            open_regular_file(path)
                .ok()
                .and_then(|file| {
                    file.try_lock_shared().ok()?;
                    CaptureReader::new(file).ok()
                })
                .and_then(|mut reader| reader.next_packet().ok().flatten())
                .is_some()
        })
        .collect::<Vec<_>>();
    paths.sort_by_key(|path| {
        fs::metadata(path)
            .and_then(|metadata| metadata.modified())
            .ok()
    });
    paths.reverse();
    paths
}

#[derive(Eq, PartialEq)]
struct LivePresentationStatus {
    state: nexray_core::CaptureState,
    counters: CaptureCounters,
    rates: (u64, u64),
    recovery_warning: Option<String>,
}

struct LiveSessionModel {
    store: Arc<PacketStore>,
    flows: Arc<Mutex<FlowAggregator>>,
    statistics: Arc<Mutex<StatisticsAggregator>>,
    handle: Option<CaptureHandle>,
    decode_worker: Option<JoinHandle<()>>,
    source: SessionSource,
    final_counters: CaptureCounters,
    saved_generation: Option<u64>,
    save_destination: Option<PathBuf>,
    recovery_path: Option<PathBuf>,
    recovery_warning: Arc<Mutex<Option<String>>>,
    presented_generation: u64,
    analysis: SessionAnalysis,
    capture_start: Option<i128>,
    started_at: Option<Instant>,
    capture_elapsed: Duration,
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
    fn start(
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

    fn refresh(&mut self, time_mode: TimeDisplayMode) {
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

    fn rebuild_presentation(&mut self, records: &[PacketRecord], time_mode: TimeDisplayMode) {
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
    fn refresh_presentation(&mut self, time_mode: TimeDisplayMode) {
        let snapshot = self.store.snapshot();
        self.presented_generation = snapshot.generation;
        self.rebuild_presentation(&snapshot.records, time_mode);
    }

    fn stop(&mut self) -> Result<(), CaptureError> {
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

    fn counters(&self) -> CaptureCounters {
        self.handle
            .as_ref()
            .map(CaptureHandle::counters)
            .unwrap_or(self.final_counters)
    }

    fn is_running(&self) -> bool {
        matches!(
            self.handle.as_ref().map(CaptureHandle::state),
            Some(nexray_core::CaptureState::Starting | nexray_core::CaptureState::Running)
        )
    }

    fn state(&self) -> nexray_core::CaptureState {
        self.handle
            .as_ref()
            .map_or(nexray_core::CaptureState::Stopped, CaptureHandle::state)
    }

    fn average_rates(&self) -> (u64, u64) {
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

    fn presentation_status(&self) -> LivePresentationStatus {
        LivePresentationStatus {
            state: self.state(),
            counters: self.counters(),
            rates: self.average_rates(),
            recovery_warning: self.recovery_warning.lock().clone(),
        }
    }

    fn mark_saved(&mut self, source: &Arc<PacketStore>, generation: u64, path: &Path) -> bool {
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
    fn needs_discard_confirmation(&self) -> bool {
        self.handle.is_some() || self.decode_worker.is_some() || self.is_dirty()
    }

    fn is_dirty(&self) -> bool {
        let generation = self.store.metadata().generation;
        generation > 0 && self.saved_generation != Some(generation)
    }

    fn discard_recovery(&mut self) {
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

fn same_capture_path(left: &Path, right: &Path) -> bool {
    left == right
        || fs::canonicalize(left)
            .ok()
            .zip(fs::canonicalize(right).ok())
            .is_some_and(|(left, right)| left == right)
}

fn remove_recovery_after_save(recovery: &Path, destination: &Path) {
    // Resolve directory aliases before cleanup. If resolution fails, retaining
    // an extra recovery is safer than unlinking a potentially saved capture.
    if let (Ok(resolved_recovery), Ok(resolved_destination)) =
        (fs::canonicalize(recovery), fs::canonicalize(destination))
        && resolved_recovery != resolved_destination
    {
        let _ = fs::remove_file(recovery);
    }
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
                .placeholder("Search packet summaries")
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
                    .first()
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
                "theme-preference",
                "time-display-mode",
                "recent-display-filters",
                "inspector",
                "columns",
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
        self.utility_view = None;
        self.interfaces = self.services.interfaces.discover();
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
            .on_click(cx.listener(|this, _, _, cx| this.show_interfaces(cx)))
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

    fn choose_capture(&mut self, window: &mut Window, cx: &mut Context<Self>) {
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

    fn request_open_capture_path(
        &mut self,
        path: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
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

    fn open_capture_path(&mut self, path: PathBuf, cx: &mut Context<Self>) {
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
                        this.utility_view = None;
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

    fn recover_latest_capture(&mut self, cx: &mut Context<Self>) {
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

    fn export_source(&self, scope: ExportScope) -> Option<ExportSource> {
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

    fn save_capture(&mut self, scope: ExportScope, cx: &mut Context<Self>) {
        self.save_capture_as(scope, false, cx);
    }

    fn save_capture_as(&mut self, scope: ExportScope, force_dialog: bool, cx: &mut Context<Self>) {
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

    fn cancel_save(&mut self) {
        if let Some(operation) = &self.save_operation {
            operation.cancellation.cancel();
            self.status_message = "Cancelling save or export…".to_owned();
        }
    }

    fn cancel_load(&mut self) {
        if let Some(operation) = &self.load_operation {
            operation.cancellation.cancel();
            self.status_message = "Cancelling capture open…".to_owned();
        }
    }

    fn cancel_filter(&mut self) {
        if let Some(operation) = &self.filter_operation {
            operation.cancellation.cancel();
            self.status_message = "Cancelling display filter scan…".to_owned();
        }
    }

    fn supersede_filter_scan(&mut self) {
        if let Some(operation) = self.filter_operation.take() {
            operation.cancellation.cancel();
        }
    }

    fn apply_display_filter(&mut self, cx: &mut Context<Self>) {
        let source = self
            .display_filter_input
            .read(cx)
            .current_value()
            .trim()
            .to_owned();
        self.start_presentation_scan(source, self.settings_file.settings.time_display_mode, cx);
    }

    fn start_presentation_scan(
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

    fn install_filter_result(&mut self, result: FilterResult) -> bool {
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

    fn clear_display_filter(&mut self, cx: &mut Context<Self>) {
        self.replace_display_filter_input(String::new(), cx);
        self.filter_error = None;
        self.start_presentation_scan(
            String::new(),
            self.settings_file.settings.time_display_mode,
            cx,
        );
    }

    fn replace_display_filter_input(&mut self, source: String, cx: &mut Context<Self>) {
        self.display_filter_input
            .update(cx, |input, cx| input.set_value(source, cx));
    }

    fn reset_session_controls(&mut self, cx: &mut Context<Self>) {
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
    }

    fn apply_filter_text(&mut self, source: String, cx: &mut Context<Self>) {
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
            .min_w(px(440.0))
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
                        Button::new("Apply Filter")
                            .size(ComponentSize::Small)
                            .primary()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.apply_display_filter(cx);
                                cx.notify();
                            })),
                    )
                    .when(self.filter_operation.is_some(), |bar| {
                        bar.child(
                            Button::new("Cancel Scan")
                                .size(ComponentSize::Small)
                                .danger()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.cancel_filter();
                                    cx.notify();
                                })),
                        )
                    })
                    .child(
                        Button::new("Clear")
                            .size(ComponentSize::Small)
                            .secondary()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.clear_display_filter(cx);
                                cx.notify();
                            })),
                    ),
            )
            .when(
                !self.settings_file.settings.recent_filters.is_empty(),
                |bar| {
                    let filters = Arc::new(self.settings_file.settings.recent_filters.clone());
                    bar.child(
                        div()
                            .text_size(px(Theme::global(cx).typography.text_sm))
                            .child(
                                Select::new("recent-display-filters")
                                    .focusable(self.control_focus["recent-display-filters"].clone())
                                    .placeholder("Recent filters")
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
                            ),
                    )
                },
            )
            .children(self.filter_error.iter().map(|error| {
                div()
                    .id("filter-error")
                    .accessibility(AccessibilityProps::new(Role::Alert).label(error.clone()))
                    .child(Label::new(error.clone()).muted(false))
            }))
    }

    fn find_packet_summary(&mut self, direction: SearchDirection, cx: &mut Context<Self>) {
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

        self.select_packet_with_intent(result.packet_id, false, false);
        if let Some(session) = &mut self.live_session {
            session.view.follow_mode = FollowMode::PausedForInspection;
        }
        self.packet_scroll
            .scroll_to_item(result.row_index, ScrollStrategy::Center);
        self.status_message = format!(
            "Summary match {} of {} for “{query}”",
            result.match_ordinal, result.match_count
        );
    }

    fn clear_packet_search(&mut self, cx: &mut Context<Self>) {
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
            .min_w(px(430.0))
            .flex_1()
            .flex()
            .gap_2()
            .child(
                div()
                    .min_w_0()
                    .flex_1()
                    .child(self.packet_search_input.clone()),
            )
            .child(
                Button::new("Previous")
                    .size(ComponentSize::Small)
                    .secondary()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.find_packet_summary(SearchDirection::Previous, cx);
                        cx.notify();
                    })),
            )
            .child(
                Button::new("Next")
                    .size(ComponentSize::Small)
                    .secondary()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.find_packet_summary(SearchDirection::Next, cx);
                        cx.notify();
                    })),
            )
            .child(
                Button::new("Clear Search")
                    .size(ComponentSize::Small)
                    .secondary()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.clear_packet_search(cx);
                        cx.notify();
                    })),
            )
    }

    fn query_bars(&self, cx: &mut Context<Self>) -> gpui::Div {
        div()
            .w_full()
            .flex()
            .flex_wrap()
            .items_start()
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
                            .width(px(160.0))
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

    fn capture_options(&self, cx: &mut Context<Self>) -> gpui::Div {
        let promiscuous_root = cx.weak_entity();
        let snapshot_root = cx.weak_entity();
        let retention_mode_root = cx.weak_entity();
        let retention_root = cx.weak_entity();
        let (retention_mode, retention_value, retention_suffix, retention_min, retention_max) =
            match self.settings_file.settings.retention {
                RetentionPolicy::Unlimited => (0, 512, "", 1, 1),
                RetentionPolicy::MaxBytes(bytes) => (1, bytes / (1024 * 1024), "MiB", 64, 8192),
                RetentionPolicy::MaxPackets(packets) => (2, packets, "packets", 1_000, 10_000_000),
            };
        let capabilities = format!(
            "Backend: live {} · layer 2 {} · promiscuous {} · capture filter {}",
            supported(self.capture_capabilities.live_capture),
            supported(self.capture_capabilities.layer2),
            supported(self.capture_capabilities.promiscuous_mode),
            supported(self.capture_capabilities.capture_filter),
        );
        div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_3()
            .child(
                Checkbox::new("promiscuous-mode")
                    .focusable(self.control_focus["promiscuous"].clone())
                    .label("Promiscuous")
                    .size(ComponentSize::Small)
                    .checked(self.capture_promiscuous)
                    .disabled(!self.capture_capabilities.promiscuous_mode)
                    .on_toggle(move |value, _, cx| {
                        let _ = promiscuous_root.update(cx, |this, cx| {
                            this.capture_promiscuous = *value;
                            this.settings_file.settings.promiscuous = *value;
                            this.persist_settings();
                            cx.notify();
                        });
                    }),
            )
            .child(Label::new("Snapshot"))
            .child(
                InputNumber::new("Application snapshot length")
                    .focusable(self.control_focus["snapshot"].clone())
                    .size(ComponentSize::Small)
                    .range(64.0, 1024.0)
                    .value(f64::from(
                        self.settings_file.settings.snapshot_length / 1024,
                    ))
                    .step(64.0)
                    .suffix("KiB")
                    .on_change(move |value, _, cx| {
                        let kib = (*value as u32).clamp(64, 1024);
                        let _ = snapshot_root.update(cx, |this, cx| {
                            this.settings_file.settings.snapshot_length = kib * 1024;
                            this.persist_settings();
                            cx.notify();
                        });
                    }),
            )
            .child(Label::new("Retention"))
            .child(
                div()
                    .text_size(px(Theme::global(cx).typography.text_sm))
                    .child(
                        Select::new("retention-mode")
                            .focusable(self.control_focus["retention-mode"].clone())
                            .accessible_label("Capture retention policy")
                            .size(ComponentSize::Small)
                            .selected(Some(retention_mode))
                            .expanded(self.retention_mode_expanded)
                            .items(vec![
                                SelectItem::new("unlimited", "Unlimited"),
                                SelectItem::new("bytes", "Maximum bytes"),
                                SelectItem::new("packets", "Maximum packets"),
                            ])
                            .on_toggle(move |expanded, _, cx| {
                                let _ = retention_mode_root.update(cx, |this, cx| {
                                    this.retention_mode_expanded = *expanded;
                                    cx.notify();
                                });
                            })
                            .on_select(cx.listener(|this, selected, _, cx| {
                                // GUIC overlay clicks must not activate controls underneath.
                                cx.stop_propagation();
                                this.settings_file.settings.retention = match selected {
                                    0 => RetentionPolicy::Unlimited,
                                    1 => RetentionPolicy::MaxBytes(512 * 1024 * 1024),
                                    2 => RetentionPolicy::MaxPackets(1_000_000),
                                    _ => return,
                                };
                                this.retention_mode_expanded = false;
                                this.persist_settings();
                                cx.notify();
                            })),
                    ),
            )
            .when(retention_mode != 0, |options| {
                options.child(
                    InputNumber::new("Capture retention limit")
                        .focusable(self.control_focus["retention"].clone())
                        .size(ComponentSize::Small)
                        .range(retention_min as f64, retention_max as f64)
                        .value(retention_value as f64)
                        .step(if retention_mode == 1 { 64.0 } else { 1_000.0 })
                        .suffix(retention_suffix)
                        .on_change(move |value, _, cx| {
                            let value = (*value as u64).clamp(retention_min, retention_max);
                            let _ = retention_root.update(cx, |this, cx| {
                                this.settings_file.settings.retention = match retention_mode {
                                    1 => RetentionPolicy::MaxBytes(value * 1024 * 1024),
                                    2 => RetentionPolicy::MaxPackets(value),
                                    _ => RetentionPolicy::Unlimited,
                                };
                                this.persist_settings();
                                cx.notify();
                            });
                        }),
                )
            })
            .child(Label::new(capabilities))
    }

    fn utility_panel(&self, view: UtilityView, cx: &mut Context<Self>) -> gpui::Div {
        let title = match view {
            UtilityView::Settings => "Settings",
            UtilityView::Diagnostics => "Diagnostics",
            UtilityView::About => "About Nexray",
            UtilityView::FilterHelp => "Display Filter Reference",
        };
        let content = match view {
            UtilityView::Settings => div()
                .flex()
                .flex_col()
                .gap_3()
                .child(Label::new("Appearance"))
                .child(
                    div().text_size(px(Theme::global(cx).typography.text_sm)).child(Select::new("theme-preference").size(ComponentSize::Small)
                        .focusable(self.control_focus["theme-preference"].clone())
                        .accessible_label("Application theme")
                        .selected(Some(match self.settings_file.settings.theme {
                            ThemePreference::Light => 0,
                            ThemePreference::Dark => 1,
                            ThemePreference::System => 2,
                        }))
                        .expanded(self.theme_expanded)
                        .items(vec![
                            SelectItem::new("light", "Light"),
                            SelectItem::new("dark", "Dark"),
                            SelectItem::new("system", "System"),
                        ])
                        .on_toggle(cx.listener(|this, expanded, _, cx| {
                            this.theme_expanded = *expanded;
                            cx.notify();
                        }))
                        .on_select(cx.listener(|this, selected, _, cx| {
                        // GUIC overlay clicks must not activate controls underneath.
                        cx.stop_propagation();
                            this.settings_file.settings.theme = match selected {
                                0 => ThemePreference::Light,
                                1 => ThemePreference::Dark,
                                2 => ThemePreference::System,
                                _ => return,
                            };
                            apply_theme_preference(this.settings_file.settings.theme, cx);
                            this.theme_expanded = false;
                            this.persist_settings();
                            cx.notify();
                        }))),
                )
                .child(Label::new("Workspace layout"))
                .child(Label::new("Inspector height"))
                .child(
                    InputNumber::new("Inspector height percent")
                        .focusable(self.control_focus["inspector"].clone())
                        .range(25.0, 70.0)
                        .value(f64::from(
                            self.settings_file.settings.inspector_height_percent,
                        ))
                        .step(1.0)
                        .suffix("%")
                        .on_change(cx.listener(|this, value: &f64, _, cx| {
                            this.settings_file.settings.inspector_height_percent =
                                (*value as u8).clamp(25, 70);
                            this.persist_settings();
                            cx.notify();
                        })),
                )
                .child(Label::new("Packet column scale"))
                .child(
                    InputNumber::new("Packet column scale percent")
                        .focusable(self.control_focus["columns"].clone())
                        .range(75.0, 175.0)
                        .value(
                            f64::from(self.settings_file.settings.packet_columns.number) * 100.0
                                / 84.0,
                        )
                        .step(5.0)
                        .suffix("%")
                        .on_change(cx.listener(|this, value: &f64, _, cx| {
                            let scale = (*value).clamp(75.0, 175.0) / 100.0;
                            let scaled = |width: f64| (width * scale).round() as u16;
                            this.settings_file.settings.packet_columns = PacketColumnSettings {
                                number: scaled(84.0),
                                time: scaled(150.0),
                                source: scaled(220.0),
                                destination: scaled(220.0),
                                protocol: scaled(110.0),
                                length: scaled(96.0),
                                ..this.settings_file.settings.packet_columns
                            };
                            this.persist_settings();
                            cx.notify();
                        })),
                )
                .child(
                    Label::new("Capture defaults")
                        .secondary("Changes are saved immediately and apply to the next capture."),
                )
                .child(self.capture_options(cx))
                .into_any_element(),
            UtilityView::Diagnostics => {
                let counters = self
                    .live_session
                    .as_ref()
                    .map(LiveSessionModel::counters)
                    .unwrap_or_default();
                let backend = format!(
                    "Live capture: {} · Layer 2: {} · Promiscuous: {} · Capture filters: {}",
                    supported(self.capture_capabilities.live_capture),
                    supported(self.capture_capabilities.layer2),
                    supported(self.capture_capabilities.promiscuous_mode),
                    supported(self.capture_capabilities.capture_filter),
                );
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(Label::new(format!(
                        "Nexray {} · {} {} · Rust application",
                        env!("CARGO_PKG_VERSION"),
                        std::env::consts::OS,
                        std::env::consts::ARCH
                    )))
                    .child(Label::new(
                        "Runtime: GUIC 0.7.0 / GPUI platform 0.7.0 · netdev 0.48 · nex 0.29",
                    ))
                    .child(Label::new(backend))
                    .child(Label::new(format!("Kernel/backend drops: {}", counters.kernel_dropped.map_or_else(|| "unavailable from the active capture API".to_owned(), |value| value.to_string()))))
                    .child(Label::new(self.live_session.as_ref().map_or_else(
                        || "No live recovery writer".to_owned(),
                        |session| session.recovery_warning.lock().clone()
                            .unwrap_or_else(|| "Recovery active or flushed · 256 MiB per-session disk limit".to_owned())
                    )))
                    .child(Label::new("Analysis limits: 65,536 conversations/endpoints · 4,096 adaptive time buckets"))
                    .child(Label::new(format!("Packets omitted from new conversations: {}", self.live_session.as_ref()
                        .map(|session| session.flows.lock().omitted_packets())
                        .or_else(|| self.session.as_ref().map(|session| session.flows.omitted_packets()))
                        .unwrap_or(0))))
                    .child(Label::new(format!(
                        "Interfaces: {} · Received: {} packets / {} bytes · Accepted: {}",
                        self.interfaces.len(),
                        counters.packets_received,
                        counters.bytes_received,
                        counters.packets_retained
                    )))
                    .child(Label::new(format!(
                        "Loss: {} queue drops · {} retention drops · {} parse failures",
                        counters.packets_dropped_queue,
                        counters.packets_dropped_retention,
                        counters.parse_failures
                    )))
                    .child(Label::new(format!(
                        "Recent errors: {}",
                        self.recent_errors.len()
                    )))
                    .children(self.recent_errors.iter().take(10).enumerate().map(
                        |(index, error)| Label::new(format!("{}. {error}", index + 1)).muted(true),
                    ))
                    .into_any_element()
            }
            UtilityView::FilterHelp => div().flex().flex_col().gap_2()
                .child(Label::new("Filter packets with protocol names, field comparisons, &&, ||, ! and parentheses."))
                .child(Label::new("Examples: tcp · udp && udp.dst_port == 53 · ip.src == 192.0.2.1 · frame.len >= 128"))
                .child(Label::new("Use quoted strings for text, true/false for flags, and decimal integers for numeric fields."))
                .child(Label::new("Summary search is independent of display filters. Missing fields do not match comparisons."))
                .child(horizontal_table("filter-reference", DataTable::new("filter-fields")
                    .columns(vec![DataColumn::new("field", "Field").width(180.0),
                        DataColumn::new("type", "Type").width(100.0),
                        DataColumn::new("meaning", "Meaning").width(500.0)])
                    .rows(nexray_filter::FIELD_REGISTRY.iter().map(|field| DataRow::new(field.name,
                        vec![field.name.to_owned(), format!("{:?}", field.value_type), field.description.to_owned()])).collect())))
                .into_any_element(),
            UtilityView::About => div()
                .flex()
                .flex_col()
                .gap_2()
                .child(Label::new(format!("Nexray {}", env!("CARGO_PKG_VERSION"))))
                .child(Label::new(
                    "A native packet capture and analysis application built in Rust.",
                ))
                .child(Label::new(
                    "Capture permissions and backend availability depend on the operating system.",
                ))
                .into_any_element(),
        };
        div()
            .size_full()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(Label::new(title))
                    .child(
                        Button::new("Close")
                            .size(ComponentSize::Small)
                            .secondary()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.utility_view = None;
                                cx.notify();
                            })),
                    ),
            )
            .child(content)
    }
    fn interface_rows(&self) -> Vec<DataRow> {
        self.interfaces
            .iter()
            .map(|interface| {
                let name = interface
                    .friendly_name
                    .as_deref()
                    .unwrap_or(&interface.name);
                let address_values = interface
                    .addresses
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>();
                let primary_address = address_values
                    .iter()
                    .find(|address| !address.contains(':'))
                    .or_else(|| address_values.first());
                let addresses = primary_address.map_or_else(
                    || "—".to_owned(),
                    |primary| {
                        let remaining = address_values.len().saturating_sub(1);
                        if remaining == 0 {
                            primary.clone()
                        } else {
                            format!("{primary} (+{remaining} more)")
                        }
                    },
                );
                DataRow::new(
                    interface.name.to_string(),
                    vec![
                        name.to_string(),
                        if interface.capture_unavailable_reason.is_some() {
                            "Unavailable".to_owned()
                        } else {
                            format!("{:?}", interface.oper_state)
                        },
                        if interface.is_default {
                            "Default".to_owned()
                        } else {
                            String::new()
                        },
                        addresses,
                        interface.mac_addr.as_deref().unwrap_or("—").to_owned(),
                        interface
                            .mtu
                            .map_or_else(|| "—".to_owned(), |value| value.to_string()),
                    ],
                )
                .selected(self.selected_interface.as_deref() == Some(interface.name.as_ref()))
            })
            .collect()
    }
    fn select_packet_with_intent(&mut self, id: PacketId, extend: bool, toggle: bool) {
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

    fn navigate_packet(&mut self, key: &str, extend: bool) -> bool {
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
            .and_then(|selected| ids.iter().position(|id| *id == selected));
        let target = match key {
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
        if !analysis.view.expanded_detail_nodes.remove(&id) {
            analysis.view.expanded_detail_nodes.insert(id);
        }
        if let Some(label) = analysis
            .detail_cache
            .as_ref()
            .and_then(|(_, nodes)| detail_label(nodes, id))
            .map(str::to_owned)
            && !analysis.expanded_detail_types.remove(&label)
        {
            analysis.expanded_detail_types.insert(label);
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
        analysis.view.highlighted_bytes = range;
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

fn capture_destination_format(path: &Path) -> Result<CaptureFileFormat, &'static str> {
    match path.extension().and_then(|extension| extension.to_str()) {
        Some(extension) if extension.eq_ignore_ascii_case("pcap") => Ok(CaptureFileFormat::Pcap),
        Some(extension) if extension.eq_ignore_ascii_case("pcapng") => {
            Ok(CaptureFileFormat::PcapNg)
        }
        _ => Err("Choose a filename ending in .pcap or .pcapng. The destination was not changed."),
    }
}

#[cfg(test)]
fn records_for_scope(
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

#[derive(Clone, Debug)]
struct PacketTableRow {
    id: PacketId,
    timestamp_unix_nanos: i128,
    cells: [String; 7],
    semantic: PacketRowSemantic,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SearchDirection {
    Previous,
    Next,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SummarySearchMatch {
    packet_id: PacketId,
    row_index: usize,
    match_ordinal: usize,
    match_count: usize,
}

fn find_summary_match(
    rows: &VecDeque<PacketTableRow>,
    query: &str,
    selected: Option<PacketId>,
    direction: SearchDirection,
) -> Option<SummarySearchMatch> {
    let query = query.trim().to_lowercase();
    if query.is_empty() {
        return None;
    }
    let matches = rows
        .iter()
        .enumerate()
        .filter(|(_, row)| {
            row.cells
                .iter()
                .any(|cell| cell.to_lowercase().contains(&query))
        })
        .map(|(row_index, row)| (row_index, row.id))
        .collect::<Vec<_>>();
    if matches.is_empty() {
        return None;
    }

    let selected_index =
        selected.and_then(|packet_id| rows.iter().position(|candidate| candidate.id == packet_id));
    let match_index = match direction {
        SearchDirection::Next => selected_index
            .and_then(|selected_index| {
                matches
                    .iter()
                    .position(|(row_index, _)| *row_index > selected_index)
            })
            .unwrap_or(0),
        SearchDirection::Previous => selected_index
            .and_then(|selected_index| {
                matches
                    .iter()
                    .rposition(|(row_index, _)| *row_index < selected_index)
            })
            .unwrap_or(matches.len() - 1),
    };
    let (row_index, packet_id) = matches[match_index];
    Some(SummarySearchMatch {
        packet_id,
        row_index,
        match_ordinal: match_index + 1,
        match_count: matches.len(),
    })
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum PacketRowSemantic {
    #[default]
    Normal,
    Malformed,
    Reset,
    Discovery,
    Control,
}

impl PacketTableRow {
    fn from_packet(packet: &PacketRecord, capture_start: i128) -> Self {
        Self::from_packet_with_time(packet, capture_start, None, TimeDisplayMode::Relative)
    }

    fn from_packet_with_time(
        packet: &PacketRecord,
        capture_start: i128,
        previous: Option<i128>,
        mode: TimeDisplayMode,
    ) -> Self {
        Self {
            id: packet.id,
            timestamp_unix_nanos: packet.timestamp.unix_nanos,
            cells: [
                packet.id.to_string(),
                format_packet_time(packet.timestamp.unix_nanos, capture_start, previous, mode),
                packet.summary.source.to_string(),
                packet.summary.destination.to_string(),
                packet.summary.protocol.display_name().to_owned(),
                packet.original_len.to_string(),
                packet.summary.info.to_string(),
            ],
            semantic: packet_row_semantic(packet),
        }
    }
}

fn packet_row_semantic(packet: &PacketRecord) -> PacketRowSemantic {
    if matches!(
        packet.parse_status,
        PacketParseStatus::Malformed(_) | PacketParseStatus::Truncated(_)
    ) {
        PacketRowSemantic::Malformed
    } else if packet.summary.tcp_flags.is_some_and(|flags| flags.rst) {
        PacketRowSemantic::Reset
    } else if matches!(
        packet.summary.protocol,
        nexray_core::ProtocolId::Dns | nexray_core::ProtocolId::Dhcp | nexray_core::ProtocolId::Arp
    ) {
        PacketRowSemantic::Discovery
    } else if matches!(
        packet.summary.protocol,
        nexray_core::ProtocolId::Icmp
            | nexray_core::ProtocolId::Icmpv6
            | nexray_core::ProtocolId::Ndp
    ) {
        PacketRowSemantic::Control
    } else {
        PacketRowSemantic::Normal
    }
}

fn packet_row_background(semantic: PacketRowSemantic, theme: &Theme) -> gpui::Hsla {
    match semantic {
        PacketRowSemantic::Normal => theme.background(),
        PacketRowSemantic::Malformed => theme.danger().opacity(0.18),
        PacketRowSemantic::Reset => theme.warning().opacity(0.18),
        PacketRowSemantic::Discovery => theme.info().opacity(0.12),
        PacketRowSemantic::Control => theme.success().opacity(0.10),
    }
}

fn packet_rows_from_records(records: &[PacketRecord]) -> VecDeque<PacketTableRow> {
    let capture_start = records
        .first()
        .map_or(0, |packet| packet.timestamp.unix_nanos);
    records
        .iter()
        .map(|packet| PacketTableRow::from_packet(packet, capture_start))
        .collect()
}

fn append_bounded_preview(
    rows: &mut VecDeque<PacketTableRow>,
    packet: &PacketRecord,
    capture_start: i128,
    limit: usize,
) {
    if limit == 0 {
        return;
    }
    while rows.len() >= limit {
        rows.pop_front();
    }
    rows.push_back(PacketTableRow::from_packet(packet, capture_start));
}

/// Extracts the default packet-table text projection for performance testing.
pub fn extract_packet_table_cells(records: &[PacketRecord]) -> Vec<[String; 7]> {
    packet_rows_from_records(records)
        .into_iter()
        .map(|row| row.cells)
        .collect()
}

fn packet_rows_with_time<'a>(
    records: impl IntoIterator<Item = &'a PacketRecord>,
    capture_start: i128,
    mode: TimeDisplayMode,
) -> VecDeque<PacketTableRow> {
    let mut previous = None;
    records
        .into_iter()
        .map(|packet| {
            let row = PacketTableRow::from_packet_with_time(packet, capture_start, previous, mode);
            previous = Some(packet.timestamp.unix_nanos);
            row
        })
        .collect()
}

// Imported rows are already in capture order. Changing their time column
// does not require cloning the entire packet store or rebuilding the other cells.
fn set_import_time_mode(
    rows: &RwLock<VecDeque<PacketTableRow>>,
    mode: TimeDisplayMode,
    cancellation: &CancellationToken,
) -> Result<(), CaptureFileError> {
    if mode == TimeDisplayMode::Relative {
        return Ok(());
    }
    let mut previous = None;
    for row in rows.write().iter_mut() {
        if cancellation.is_cancelled() {
            return Err(CaptureFileError::Cancelled);
        }
        row.cells[PacketColumn::Time.index()] =
            format_packet_time(row.timestamp_unix_nanos, 0, previous, mode);
        previous = Some(row.timestamp_unix_nanos);
    }
    Ok(())
}

fn format_relative_time(nanos: i128) -> String {
    let negative = nanos < 0;
    let magnitude = nanos.checked_abs().unwrap_or(i128::MAX);
    let seconds = magnitude / 1_000_000_000;
    let micros = (magnitude % 1_000_000_000) / 1_000;
    if negative {
        format!("-{seconds}.{micros:06}")
    } else {
        format!("{seconds}.{micros:06}")
    }
}

fn columns_for_time(
    mut columns: PacketColumnSettings,
    mode: TimeDisplayMode,
) -> PacketColumnSettings {
    if matches!(mode, TimeDisplayMode::Local | TimeDisplayMode::Utc) {
        columns.time = columns.time.max(310);
    }
    columns
}

fn format_packet_time(
    unix_nanos: i128,
    capture_start: i128,
    previous: Option<i128>,
    mode: TimeDisplayMode,
) -> String {
    match mode {
        TimeDisplayMode::Relative => format_relative_time(unix_nanos - capture_start),
        TimeDisplayMode::Delta => {
            format_relative_time(previous.map_or(0, |value| unix_nanos - value))
        }
        TimeDisplayMode::Local => format_absolute_time(unix_nanos, false),
        TimeDisplayMode::Utc => format_absolute_time(unix_nanos, true),
    }
}

fn format_absolute_time(unix_nanos: i128, utc: bool) -> String {
    let seconds = unix_nanos.div_euclid(1_000_000_000);
    let nanoseconds = unix_nanos.rem_euclid(1_000_000_000) as u32;
    let Ok(seconds) = i64::try_from(seconds) else {
        return format!("{unix_nanos} ns");
    };
    let Some(timestamp) = DateTime::<Utc>::from_timestamp(seconds, nanoseconds) else {
        return format!("{unix_nanos} ns");
    };
    if utc {
        timestamp.format("%Y-%m-%d %H:%M:%S%.6f UTC").to_string()
    } else {
        timestamp
            .with_timezone(&Local)
            .format("%Y-%m-%d %H:%M:%S%.6f %:z")
            .to_string()
    }
}

fn analysis_tabs(active: AnalysisTab, root: WeakEntity<NexrayRoot>) -> gpui::Div {
    let tabs = [
        (AnalysisTab::Packets, "Packets"),
        (AnalysisTab::Conversations, "Conversations"),
        (AnalysisTab::Endpoints, "Endpoints"),
        (AnalysisTab::Statistics, "Statistics"),
    ];
    div()
        .flex()
        .gap_1()
        .children(tabs.into_iter().map(|(tab, label)| {
            let entity = root.clone();
            Button::new(label)
                .id(format!("analysis-tab-{label}"))
                .size(ComponentSize::Small)
                .secondary()
                .when(active == tab, Button::primary)
                .on_click(move |_, _, cx| {
                    let _ = entity.update(cx, |this, cx| {
                        this.set_analysis_tab(tab);
                        cx.notify();
                    });
                })
        }))
}

const ANALYSIS_PAGE_SIZE: usize = 200;

fn analysis_page_bounds(total: usize, page: usize) -> (usize, usize) {
    let page = page.min(total.saturating_sub(1) / ANALYSIS_PAGE_SIZE);
    (page, page * ANALYSIS_PAGE_SIZE)
}

fn analysis_pager(total: usize, page: usize, root: WeakEntity<NexrayRoot>) -> gpui::Div {
    let (page, start) = analysis_page_bounds(total, page);
    div()
        .flex()
        .gap_2()
        .items_center()
        .child(
            Paginator::new("analysis-pages")
                .from_total(total, ANALYSIS_PAGE_SIZE)
                .page(page)
                .size(ComponentSize::Small)
                .on_select(move |page, _, cx| {
                    let _ = root.update(cx, |this, cx| {
                        this.analysis_page = *page;
                        cx.notify();
                    });
                }),
        )
        .child(Label::new(format!(
            "{}–{} of {total}",
            if total == 0 { 0 } else { start + 1 },
            (start + ANALYSIS_PAGE_SIZE).min(total)
        )))
}

fn conversations_table(
    flows: Vec<FlowRecord>,
    page: usize,
    root: WeakEntity<NexrayRoot>,
) -> AnyElement {
    let total = flows.len();
    let (page, start) = analysis_page_bounds(total, page);
    let pager = analysis_pager(total, page, root.clone());
    let flows = flows
        .into_iter()
        .skip(start)
        .take(ANALYSIS_PAGE_SIZE)
        .collect::<Vec<_>>();
    let filters = Arc::new(
        flows
            .iter()
            .map(|flow| (flow.id.0.to_string(), conversation_filter(flow)))
            .collect::<BTreeMap<_, _>>(),
    );
    let rows = flows
        .into_iter()
        .map(|flow| {
            let (handshake, sequence_ab, sequence_ba) = flow.tcp.map_or_else(
                || ("—".to_string(), "—".to_string(), "—".to_string()),
                |tcp| {
                    (
                        tcp.handshake_duration_nanos
                            .map(format_relative_time)
                            .unwrap_or_else(|| "—".to_string()),
                        format_tcp_sequence_summary(tcp.direction_ab),
                        format_tcp_sequence_summary(tcp.direction_ba),
                    )
                },
            );
            DataRow::new(
                flow.id.0.to_string(),
                vec![
                    format!("{:?}", flow.key.transport),
                    flow.key.endpoint_a.to_string(),
                    flow.key.endpoint_b.to_string(),
                    flow.packets_ab.to_string(),
                    flow.packets_ba.to_string(),
                    flow.bytes_ab.to_string(),
                    flow.bytes_ba.to_string(),
                    flow.total_packets().to_string(),
                    flow.total_bytes().to_string(),
                    format_relative_time(flow.last_seen.unix_nanos - flow.first_seen.unix_nanos),
                    handshake,
                    sequence_ab,
                    sequence_ba,
                ],
            )
        })
        .collect::<Vec<_>>();
    div()
        .w_full()
        .flex_1()
        .min_h_0()
        .flex()
        .flex_col()
        .gap_2()
        .child(pager.flex_shrink_0())
        .child(
            CompactTable::new(
                "conversations",
                vec![
                    DataColumn::new("protocol", "Protocol").width(100.0),
                    DataColumn::new("endpoint-a", "Endpoint A").width(400.0),
                    DataColumn::new("endpoint-b", "Endpoint B").width(400.0),
                    DataColumn::new("packets-ab", "Packets A→B").width(120.0),
                    DataColumn::new("packets-ba", "Packets B→A").width(120.0),
                    DataColumn::new("bytes-ab", "Bytes A→B").width(110.0),
                    DataColumn::new("bytes-ba", "Bytes B→A").width(110.0),
                    DataColumn::new("packets", "Packets").width(100.0),
                    DataColumn::new("bytes", "Bytes").width(120.0),
                    DataColumn::new("duration", "Duration").width(120.0),
                    DataColumn::new("handshake", "TCP Handshake").width(140.0),
                    DataColumn::new("sequence-ab", "Seq/Ack A→B").width(440.0),
                    DataColumn::new("sequence-ba", "Seq/Ack B→A").width(440.0),
                ],
                rows,
            )
            .scrollable()
            .on_row_select(move |id, _, cx| {
                if let Some(filter) = filters.get(id.as_ref()) {
                    let filter = filter.clone();
                    let _ = root.update(cx, |this, cx| {
                        this.apply_filter_text(filter, cx);
                        this.set_analysis_tab(AnalysisTab::Packets);
                        cx.notify();
                    });
                }
            }),
        )
        .into_any_element()
}

fn format_tcp_sequence_summary(summary: TcpSequenceSummary) -> String {
    fn range(first: Option<u32>, last: Option<u32>) -> String {
        match (first, last) {
            (Some(first), Some(last)) if first != last => format!("{first}…{last}"),
            (Some(value), _) | (_, Some(value)) => value.to_string(),
            (None, None) => "—".to_string(),
        }
    }

    format!(
        "seq {} · ack {}",
        range(summary.first_sequence, summary.last_sequence),
        range(summary.first_acknowledgment, summary.last_acknowledgment)
    )
}

fn conversation_filter(flow: &FlowRecord) -> String {
    let a = flow.key.endpoint_a;
    let b = flow.key.endpoint_b;
    match flow.key.transport {
        nexray_flow::TransportProtocol::Tcp | nexray_flow::TransportProtocol::Udp => {
            let (protocol, source_port, destination_port) =
                if flow.key.transport == nexray_flow::TransportProtocol::Tcp {
                    ("tcp", "tcp.src_port", "tcp.dst_port")
                } else {
                    ("udp", "udp.src_port", "udp.dst_port")
                };
            format!(
                "{protocol} && ((ip.src == {} && {source_port} == {} && ip.dst == {} && {destination_port} == {}) || (ip.src == {} && {source_port} == {} && ip.dst == {} && {destination_port} == {}))",
                a.address, a.port, b.address, b.port, b.address, b.port, a.address, a.port,
            )
        }
        nexray_flow::TransportProtocol::Icmp => format!(
            "icmp && ((ip.src == {} && ip.dst == {}) || (ip.src == {} && ip.dst == {}))",
            a.address, b.address, b.address, a.address,
        ),
        nexray_flow::TransportProtocol::Icmpv6 => format!(
            "icmpv6 && ((ip.src == {} && ip.dst == {}) || (ip.src == {} && ip.dst == {}))",
            a.address, b.address, b.address, a.address,
        ),
        nexray_flow::TransportProtocol::Other(_) => format!(
            "(ip.src == {} && ip.dst == {}) || (ip.src == {} && ip.dst == {})",
            a.address, b.address, b.address, a.address,
        ),
    }
}

fn endpoints_table(
    statistics: &StatisticsSnapshot,
    page: usize,
    root: WeakEntity<NexrayRoot>,
) -> AnyElement {
    let total = statistics.endpoints.len();
    let (page, start) = analysis_page_bounds(total, page);
    let pager = analysis_pager(total, page, root);
    let rows = statistics
        .endpoints
        .iter()
        .enumerate()
        .skip(start)
        .take(ANALYSIS_PAGE_SIZE)
        .map(|(index, (address, packets))| {
            DataRow::new(
                index.to_string(),
                vec![address.to_string(), packets.to_string()],
            )
        })
        .collect::<Vec<_>>();
    div()
        .w_full()
        .flex_1()
        .min_h_0()
        .flex()
        .flex_col()
        .gap_2()
        .child(pager.flex_shrink_0())
        .child(
            CompactTable::new(
                "endpoints",
                vec![
                    DataColumn::new("address", "Address").width(360.0),
                    DataColumn::new("packets", "Observed Packets").width(180.0),
                ],
                rows,
            )
            .scrollable(),
        )
        .into_any_element()
}

fn statistics_view(
    statistics: &StatisticsSnapshot,
    mut flows: Vec<FlowRecord>,
    scope: StatisticsScope,
    has_displayed_statistics: bool,
    root: WeakEntity<NexrayRoot>,
) -> AnyElement {
    let protocol_rows = statistics
        .protocols
        .iter()
        .map(|(protocol, packets)| {
            DataRow::new(
                protocol.display_name(),
                vec![protocol.display_name().to_owned(), packets.to_string()],
            )
        })
        .collect::<Vec<_>>();
    let timeline = downsample_timeline(&statistics.timeline, 512);
    let origin = timeline.first().map_or(0, |(time, _, _)| *time);
    let packet_rate = statistics_chart(
        "packet-rate",
        "Packets over time (seconds)",
        false,
        timeline
            .iter()
            .map(|(time, packets, _)| {
                ChartPoint::numeric(
                    time.saturating_sub(origin) as f64 / 1_000_000_000.0,
                    *packets as f64,
                )
            })
            .collect(),
    );
    let byte_rate = statistics_chart(
        "byte-rate",
        "Bytes over time (seconds)",
        false,
        timeline
            .iter()
            .map(|(time, _, bytes)| {
                ChartPoint::numeric(
                    time.saturating_sub(origin) as f64 / 1_000_000_000.0,
                    *bytes as f64,
                )
            })
            .collect(),
    );
    let protocol_chart = statistics_chart(
        "protocol-mix",
        "Top protocols",
        true,
        statistics
            .protocols
            .iter()
            .take(12)
            .map(|(protocol, packets)| {
                ChartPoint::category(protocol.display_name(), *packets as f64)
            })
            .collect(),
    );
    let packet_size_chart = statistics_chart(
        "packet-size-distribution",
        "Packet size distribution",
        true,
        statistics
            .packet_sizes
            .iter()
            .map(|(bucket, packets)| ChartPoint::category(bucket.label(), *packets as f64))
            .collect(),
    );
    let endpoint_rows = statistics
        .endpoints
        .iter()
        .take(10)
        .enumerate()
        .map(|(index, (address, packets))| {
            DataRow::new(
                index.to_string(),
                vec![address.to_string(), packets.to_string()],
            )
        })
        .collect::<Vec<_>>();
    flows.sort_by_key(|flow| std::cmp::Reverse(flow.total_bytes()));
    let conversation_rows = flows
        .into_iter()
        .take(10)
        .map(|flow| {
            DataRow::new(
                flow.id.0.to_string(),
                vec![
                    format!("{:?}", flow.key.transport),
                    flow.key.endpoint_a.to_string(),
                    flow.key.endpoint_b.to_string(),
                    flow.total_packets().to_string(),
                    flow.total_bytes().to_string(),
                ],
            )
        })
        .collect::<Vec<_>>();
    let protocol_table = CompactTable::new(
        "protocol-statistics",
        vec![
            DataColumn::new("protocol", "Protocol").width(280.0),
            DataColumn::new("packets", "Packets").width(160.0),
        ],
        protocol_rows,
    );
    let endpoint_table = CompactTable::new(
        "top-endpoint-statistics",
        vec![
            DataColumn::new("address", "Top Endpoints").width(400.0),
            DataColumn::new("packets", "Packets").width(120.0),
        ],
        endpoint_rows,
    );
    let conversation_table = CompactTable::new(
        "top-conversation-statistics",
        vec![
            DataColumn::new("protocol", "Protocol").width(90.0),
            DataColumn::new("endpoint-a", "Endpoint A").width(400.0),
            DataColumn::new("endpoint-b", "Endpoint B").width(400.0),
            DataColumn::new("packets", "Packets").width(100.0),
            DataColumn::new("bytes", "Bytes").width(110.0),
        ],
        conversation_rows,
    );
    div()
        .id("statistics-scroll")
        .w_full()
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .flex()
        .flex_col()
        .gap_3()
        .child(
            div()
                .w_full()
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    Label::new(match scope {
                        StatisticsScope::AllPackets => "All Captured Packets",
                        StatisticsScope::DisplayedPackets => "Displayed Packets",
                    })
                    .secondary(format!(
                        "{} packets · {} bytes · {} time buckets · {} endpoint observations omitted",
                        statistics.total_packets,
                        statistics.total_bytes,
                        statistics.timeline.len(),
                        statistics.omitted_endpoint_observations
                    )),
                )
                .child(
                    div()
                        .flex()
                        .gap_1()
                        .child(
                            Button::new("All Packets")
                                .size(ComponentSize::Small)
                                .secondary()
                                .when(scope == StatisticsScope::AllPackets, Button::primary)
                                .on_click({
                                    let root = root.clone();
                                    move |_, _, cx| {
                                        let _ = root.update(cx, |this, cx| {
                                            this.set_statistics_scope(StatisticsScope::AllPackets);
                                            cx.notify();
                                        });
                                    }
                                }),
                        )
                        .child(
                            Button::new("Displayed Packets")
                                .size(ComponentSize::Small)
                                .secondary()
                                .disabled(!has_displayed_statistics)
                                .when(scope == StatisticsScope::DisplayedPackets, Button::primary)
                                .on_click(move |_, _, cx| {
                                    let _ = root.update(cx, |this, cx| {
                                        this.set_statistics_scope(
                                            StatisticsScope::DisplayedPackets,
                                        );
                                        cx.notify();
                                    });
                                }),
                        ),
                ),
        )
        .child(
            div()
                .w_full()
                .flex_shrink_0()
                .flex()
                .gap_3()
                .child(div().min_w_0().flex_1().child(packet_rate))
                .child(div().min_w_0().flex_1().child(byte_rate)),
        )
        .child(
            div()
                .w_full()
                .flex_shrink_0()
                .flex()
                .gap_3()
                .child(div().min_w_0().flex_1().child(protocol_chart))
                .child(div().min_w_0().flex_1().child(packet_size_chart)),
        )
        .child(div().flex_shrink_0().child(protocol_table))
        .child(
            div()
                .w_full()
                .flex_shrink_0()
                .flex()
                .gap_3()
                .child(div().min_w_0().flex_1().child(endpoint_table))
                .child(div().min_w_0().flex_1().child(conversation_table)),
        )
        .into_any_element()
}

fn downsample_timeline(
    timeline: &[nexray_stats::TimeBucket],
    maximum_points: usize,
) -> Vec<(i128, u64, u64)> {
    if maximum_points == 0 || timeline.is_empty() {
        return Vec::new();
    }
    let chunk_size = timeline.len().div_ceil(maximum_points).max(1);
    timeline
        .chunks(chunk_size)
        .map(|chunk| {
            (
                chunk[0].start_unix_nanos,
                chunk
                    .iter()
                    .fold(0_u64, |total, bucket| total.saturating_add(bucket.packets)),
                chunk
                    .iter()
                    .fold(0_u64, |total, bucket| total.saturating_add(bucket.bytes)),
            )
        })
        .collect()
}

fn packet_table(
    rows: Arc<RwLock<VecDeque<PacketTableRow>>>,
    view: &CaptureSessionViewState,
    scroll: UniformListScrollHandle,
    root: WeakEntity<NexrayRoot>,
    theme: Theme,
    list_height: f32,
    settings: &AppSettings,
) -> AnyElement {
    let columns = columns_for_time(settings.packet_columns, settings.time_display_mode);
    let colorization = settings.protocol_colorization;
    let selected_packets = view.selected_packets.clone();
    let minimum_width = columns
        .order
        .iter()
        .filter(|column| columns.visible[column.index()])
        .map(|column| columns.width(*column).map_or(240.0, f32::from))
        .sum::<f32>();
    let empty_message = if view.applied_filter.is_some() {
        "No packets match the display filter. Clear or edit the filter."
    } else {
        "No packets captured yet."
    };
    let header = div()
        .w_full()
        .h(px(TABLE_HEADER_HEIGHT))
        .flex()
        .items_center()
        .text_color(theme.muted_foreground())
        .children(
            columns
                .order
                .into_iter()
                .filter(|column| columns.visible[column.index()])
                .map(|column| packet_column_cell(column.label(), column, columns)),
        );
    let row_count = rows.read().len();
    let list_theme = theme.clone();
    let keyboard_root = root.clone();
    let wheel_root = root.clone();
    let list = VirtualList::new("packet-virtual-list", row_count, move |range, _, _| {
        range
            .filter_map(|index| rows.read().get(index).cloned().map(|row| (index, row)))
            .map(|(index, row)| {
                let entity = root.clone();
                let row_id = row.id;
                let selected = selected_packets.contains(&row_id);
                div()
                    .id(format!("packet-row-{}", row_id.0))
                    .accessibility(
                        AccessibilityProps::new(Role::Row)
                            .label(row.cells.join(" · "))
                            .selected(selected),
                    )
                    .w_full()
                    .h(px(TABLE_ROW_HEIGHT))
                    .flex()
                    .items_center()
                    .overflow_hidden()
                    .border_b_1()
                    .border_color(list_theme.border().opacity(0.55))
                    .bg(if selected {
                        list_theme.primary().opacity(0.16)
                    } else if colorization && row.semantic != PacketRowSemantic::Normal {
                        packet_row_background(row.semantic, &list_theme)
                    } else if index % 2 == 1 {
                        list_theme.secondary().opacity(0.05)
                    } else {
                        list_theme.background()
                    })
                    .cursor_pointer()
                    .on_click(move |event, _, cx| {
                        let modifiers = event.modifiers();
                        let _ = entity.update(cx, |this, cx| {
                            this.select_packet_with_intent(
                                row_id,
                                modifiers.shift,
                                modifiers.platform || modifiers.control,
                            );
                            cx.notify();
                        });
                    })
                    .children(
                        columns
                            .order
                            .into_iter()
                            .filter(|column| columns.visible[column.index()])
                            .map(|column| {
                                packet_column_cell(
                                    if selected && column == PacketColumn::Number {
                                        format!("▶ {}", row.cells[column.index()])
                                    } else {
                                        row.cells[column.index()].clone()
                                    },
                                    column,
                                    columns,
                                )
                            }),
                    )
                    .into_any_element()
            })
            .collect()
    })
    .height(px(list_height))
    .track_scroll(scroll);
    div()
        .id("packet-table")
        .accessibility(AccessibilityProps::new(Role::Table).label("Captured packets"))
        .tab_index(0)
        .key_context("NexrayPacketTable")
        .on_key_down(move |event: &KeyDownEvent, _, cx| {
            if matches!(event.keystroke.key.as_str(), "up" | "down" | "home" | "end")
                && keyboard_root
                    .update(cx, |this, cx| {
                        let handled = this
                            .navigate_packet(&event.keystroke.key, event.keystroke.modifiers.shift);
                        if handled {
                            cx.notify();
                        }
                        handled
                    })
                    .unwrap_or(false)
            {
                cx.stop_propagation();
            }
        })
        .on_scroll_wheel(move |event: &ScrollWheelEvent, _, cx| {
            let upward = match event.delta {
                ScrollDelta::Lines(point) => point.y > 0.0,
                ScrollDelta::Pixels(point) => point.y > px(0.0),
            };
            if upward {
                let _ = wheel_root.update(cx, |this, cx| {
                    this.pause_follow_mode();
                    cx.notify();
                });
            }
        })
        .w_full()
        .flex_shrink_0()
        .rounded(px(theme.radius.lg))
        .border_1()
        .border_color(theme.border())
        .overflow_hidden()
        .child(
            div()
                .id("packet-horizontal-scroll")
                .min_w_0()
                .w_full()
                .overflow_x_scroll()
                .child(
                    div()
                        .w(px(minimum_width))
                        .min_w_full()
                        .child(header)
                        .child(Separator::new())
                        .child(if row_count == 0 {
                            div()
                                .h(px(list_height))
                                .flex()
                                .items_center()
                                .justify_center()
                                .child(Label::new(empty_message).muted(true))
                                .into_any_element()
                        } else {
                            list.into_any_element()
                        }),
                ),
        )
        .into_any_element()
}

fn detail_tree_node(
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
            .bg(if selected {
                theme.primary().opacity(0.12)
            } else {
                theme.background()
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
                            .color(theme.muted_foreground()),
                        )
                    })
                    .when(branch, |marker| {
                        marker.cursor_pointer().on_click(move |_, window, cx| {
                            cx.stop_propagation();
                            toggle_focus.focus(window, cx);
                            let _ = toggle_root.update(cx, |this, cx| {
                                this.toggle_detail_node(id);
                                cx.notify();
                            });
                        })
                    }),
            )
            .child(div().flex_shrink_0().child(node.label.to_string()))
            .when_some(node.value.as_ref(), |row, value| {
                row.child(
                    div()
                        .min_w_0()
                        .text_ellipsis()
                        .overflow_hidden()
                        .text_color(theme.muted_foreground())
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

fn packet_inspector(
    store: &PacketStore,
    analysis: &SessionAnalysis,
    root: WeakEntity<NexrayRoot>,
    theme: Theme,
    bytes_per_row: usize,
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
    let tree = div()
        .id("packet-details")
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
                        if let Ok(id) = id.parse() {
                            this.select_detail_node(id);
                        }
                    }
                    TreeNavigationOutcome::Toggle(id) => {
                        if let Ok(id) = id.parse() {
                            this.toggle_detail_node(id);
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
    let bytes_per_row = bytes_per_row.clamp(8, 32);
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
                )
            })
            .collect()
    })
    .height(px((height - 32.0).max(0.0)));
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
                        .px_2()
                        .flex()
                        .items_center()
                        .child("Packet Details"),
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
                        .px_2()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child("Packet Bytes")
                        .child(
                            div()
                                .flex()
                                .gap_1()
                                .child(
                                    Button::new("Copy Hex")
                                        .size(ComponentSize::Small)
                                        .secondary()
                                        .on_click(move |_, _, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                clipboard_hex(&hex_bytes),
                                            ));
                                        }),
                                )
                                .child(
                                    Button::new("Copy ASCII")
                                        .size(ComponentSize::Small)
                                        .secondary()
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
                                            .secondary()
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

fn clipboard_hex(bytes: &[u8]) -> String {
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

fn clipboard_ascii(bytes: &[u8]) -> String {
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
) -> AnyElement {
    let start = row.saturating_mul(bytes_per_row);
    let selected_end = highlighted.and_then(ByteRange::end);
    let byte_is_selected = |index: usize| {
        highlighted.is_some_and(|range| {
            selected_end.is_some_and(|selected_end| index >= range.offset && index < selected_end)
        })
    };
    let mut hex = div().flex().flex_shrink_0().items_center().ml_3();
    let mut ascii = div().flex().flex_shrink_0().items_center().ml_3();
    for index in start..start.saturating_add(bytes_per_row) {
        let selected = byte_is_selected(index);
        let background = if selected {
            theme.primary().opacity(0.28)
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
        hex = hex.child(
            div()
                .w(px(22.0))
                .flex_shrink_0()
                .bg(background)
                .child(hex_value),
        );
        ascii = ascii.child(
            div()
                .w(px(8.0))
                .flex_shrink_0()
                .bg(background)
                .child(ascii_value.to_string()),
        );
    }
    div()
        .h(px(24.0))
        .w_full()
        .font_family(theme.typography.mono_family.clone())
        .px_2()
        .flex()
        .items_center()
        .whitespace_nowrap()
        .child(
            div()
                .w(px(68.0))
                .flex_shrink_0()
                .child(format!("{start:08x}")),
        )
        .child(hex)
        .child(ascii)
        .into_any_element()
}

fn fixed_packet_cell(value: impl Into<gpui::SharedString>, width: f32) -> gpui::Div {
    div()
        .w(px(width))
        .flex_shrink_0()
        .min_w_0()
        .overflow_hidden()
        .whitespace_nowrap()
        .text_ellipsis()
        .px_2()
        .child(value.into())
}

fn flexible_packet_cell(value: impl Into<gpui::SharedString>) -> gpui::Div {
    div()
        .min_w_0()
        .flex_1()
        .overflow_hidden()
        .whitespace_nowrap()
        .text_ellipsis()
        .px_2()
        .child(value.into())
}

fn packet_column_cell(
    value: impl Into<gpui::SharedString>,
    column: PacketColumn,
    settings: PacketColumnSettings,
) -> gpui::Div {
    let value = value.into();
    match settings.width(column) {
        Some(width) => fixed_packet_cell(value, f32::from(width)),
        None => flexible_packet_cell(value),
    }
}

fn query_bar_extra_height(has_recent_filters: bool, has_filter_error: bool) -> f32 {
    let recent_filter_row = if has_recent_filters { 32.0 } else { 0.0 };
    let filter_error_row = if has_filter_error { 28.0 } else { 0.0 };
    recent_filter_row + filter_error_row
}

fn packet_workspace_dimensions(
    viewport_height: f32,
    inspector_percent: u8,
    query_extra_height: f32,
) -> (f32, f32) {
    let workspace_height = (viewport_height - 180.0 - query_extra_height.max(0.0)).max(300.0);
    let ratio = f32::from(inspector_percent.clamp(25, 70)) / 100.0;
    let inspector_height = (workspace_height * ratio).max(150.0);
    // The packet table adds a 30 px header, a 1 px separator, and two 1 px
    // borders around the list. Reserve the 8 px gap above the inspector too.
    let packet_list_height = (workspace_height - inspector_height - 41.0).max(120.0);
    (packet_list_height, inspector_height)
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
        let viewport_height = viewport_height - 40.0;
        #[cfg(target_os = "linux")]
        let viewport_height = viewport_height
            - if window_chrome::needs_titlebar(window.window_decorations(), window.is_fullscreen())
            {
                40.0
            } else {
                0.0
            };
        let query_extra_height = query_bar_extra_height(
            !self.settings_file.settings.recent_filters.is_empty(),
            self.filter_error.is_some(),
        );
        let (packet_list_height, inspector_height) = packet_workspace_dimensions(
            viewport_height,
            self.settings_file.settings.inspector_height_percent,
            query_extra_height,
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
        } else if let Some(session) = self
            .live_session
            .as_ref()
            .filter(|_| !self.interface_selection_open)
        {
            let snapshot = if matches!(
                session.view.active_analysis_tab,
                AnalysisTab::Endpoints | AnalysisTab::Statistics
            ) {
                session.statistics.lock().snapshot()
            } else {
                StatisticsSnapshot::default()
            };
            let counters = session.counters();
            let (packets_per_second, bytes_per_second) = session.average_rates();
            let running = session.is_running();
            let capture_state = session.state();
            let dirty = session.is_dirty();
            let paused = session.view.follow_mode != FollowMode::FollowingTail;
            let no_selection = session.view.selected_packets.is_empty();
            let table = packet_table(
                Arc::clone(&session.table_rows),
                &session.view,
                self.packet_scroll.clone(),
                cx.weak_entity(),
                theme.clone(),
                packet_list_height,
                &self.settings_file.settings,
            );
            let inspector = packet_inspector(
                &session.store,
                &session.analysis,
                cx.weak_entity(),
                theme.clone(),
                self.settings_file.settings.hex_bytes_per_row,
                inspector_height,
                self.control_focus["details"].clone(),
            );
            let active_tab = session.view.active_analysis_tab;
            let tab_bar = analysis_tabs(active_tab, cx.weak_entity());
            let analysis = match active_tab {
                AnalysisTab::Packets => div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(table)
                    .child(inspector)
                    .into_any_element(),
                AnalysisTab::Conversations => conversations_table(
                    session.flows.lock().snapshot(),
                    self.analysis_page,
                    cx.weak_entity(),
                ),
                AnalysisTab::Endpoints => {
                    endpoints_table(&snapshot, self.analysis_page, cx.weak_entity())
                }
                AnalysisTab::Statistics => {
                    let has_filtered = session.filtered_statistics.is_some();
                    let scope = if session.view.statistics_scope
                        == StatisticsScope::DisplayedPackets
                        && has_filtered
                    {
                        StatisticsScope::DisplayedPackets
                    } else {
                        StatisticsScope::AllPackets
                    };
                    if scope == StatisticsScope::DisplayedPackets {
                        let filtered = session
                            .filtered_statistics
                            .as_ref()
                            .map(StatisticsAggregator::snapshot)
                            .unwrap_or_default();
                        let flows = session
                            .filtered_flows
                            .as_ref()
                            .map(FlowAggregator::snapshot)
                            .unwrap_or_default();
                        statistics_view(&filtered, flows, scope, has_filtered, cx.weak_entity())
                    } else {
                        statistics_view(
                            &snapshot,
                            session.flows.lock().snapshot(),
                            scope,
                            has_filtered,
                            cx.weak_entity(),
                        )
                    }
                }
            };
            div()
                    .size_full()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div().flex().items_center().gap_2()
                        .child(self.interfaces_button(cx))
                        .child(div().child(Label::new(if running {
                            "Live Capture"
                        } else {
                            "Stopped Capture"
                        }))
                        .child(div()
                            .text_size(px(theme.typography.text_sm))
                            .text_color(theme.muted_foreground())
                            .child(format!(
                            "{:?} · {} · {} retained · {} received / {} bytes · {} pkt/s · {} B/s · {} queue drops · {} retention drops · {} parse failures · {} conversations · kernel drops {}{}{}",
                            capture_state,
                            session.source.label(),
                            session.store.len(),
                            counters.packets_received,
                            counters.bytes_received,
                            packets_per_second,
                            bytes_per_second,
                            counters.packets_dropped_queue,
                            counters.packets_dropped_retention,
                            counters.parse_failures,
                            session.flows.lock().len(),
                            counters.kernel_dropped.map_or_else(|| "unavailable".to_owned(), |value| value.to_string()),
                            if dirty { " · unsaved" } else { " · saved" },
                            if session.recovery_warning.lock().is_some() { " · recovery unavailable (see Diagnostics)" } else { "" }
                        )))),
                    )
                    .child(self.query_bars(cx))
                    .child(
                        div().w_full().flex().items_center().justify_between().gap_2()
                            .child(div()
                            .flex()
                            .gap_2()
                            .child(
                                Button::new(if running {
                                    "Stop Capture"
                                } else {
                                    "Start New Capture"
                                })
                                .size(ComponentSize::Small)
                                .danger()
                                .disabled(!running && !self.capture_capabilities.live_capture)
                                .on_click(cx.listener(
                                    |this, _, window, cx| {
                                        this.request_toggle_capture(window, cx);
                                    },
                                )),
                            )
                            .child(Button::new("Save Capture…").size(ComponentSize::Small).on_click(cx.listener(
                                |this, _, _, cx| this.save_capture(ExportScope::EntireSession, cx),
                            )))
                            .child(Button::new("Export Displayed…").size(ComponentSize::Small).secondary().on_click(
                                cx.listener(|this, _, _, cx| {
                                    this.save_capture(ExportScope::DisplayedPackets, cx);
                                }),
                            ))
                            .child(
                                Button::new("Export Selected…")
                                    .size(ComponentSize::Small)
                                    .secondary()
                                    .disabled(no_selection)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.save_capture(ExportScope::SelectedPackets, cx);
                                    })),
                            )
                            .when(paused, |actions| {
                                actions.child(Button::new("Jump to Latest").size(ComponentSize::Small).primary().on_click(
                                    cx.listener(|this, _, _, cx| {
                                        if let Some(session) = &mut this.live_session {
                                            session.view.follow_mode = FollowMode::FollowingTail;
                                        }
                                        this.packet_scroll.scroll_to_bottom();
                                        cx.notify();
                                    }),
                                ))
                            })
                            .when(saving, |actions| actions.child(
                                Button::new("Cancel Export").size(ComponentSize::Small).danger().on_click(cx.listener(
                                    |this, _, _, cx| { this.cancel_save(); cx.notify(); },
                                )),
                            )),
                            )
                            .child(tab_bar.flex_shrink_0())
                    )
                    .when(active_tab == AnalysisTab::Statistics
                        && session.view.applied_filter.is_some()
                        && session.filtered_statistics.is_none(), |panel| panel.child(Label::new(
                            "Displayed statistics expired after retention. Stop capture and reapply the filter to refresh."
                        )))
                    .child(analysis)
        } else if let Some(session) = self
            .session
            .as_ref()
            .filter(|_| !self.interface_selection_open)
        {
            let snapshot = if matches!(
                session.view.active_analysis_tab,
                AnalysisTab::Endpoints | AnalysisTab::Statistics
            ) {
                session.statistics.snapshot()
            } else {
                StatisticsSnapshot::default()
            };
            let no_selection = session.view.selected_packets.is_empty();
            let table = packet_table(
                Arc::clone(&session.table_rows),
                &session.view,
                self.packet_scroll.clone(),
                cx.weak_entity(),
                theme.clone(),
                packet_list_height,
                &self.settings_file.settings,
            );
            let inspector = packet_inspector(
                &session.store,
                &session.analysis,
                cx.weak_entity(),
                theme.clone(),
                self.settings_file.settings.hex_bytes_per_row,
                inspector_height,
                self.control_focus["details"].clone(),
            );
            let active_tab = session.view.active_analysis_tab;
            let tab_bar = analysis_tabs(active_tab, cx.weak_entity());
            let analysis = match active_tab {
                AnalysisTab::Packets => div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(table)
                    .child(inspector)
                    .into_any_element(),
                AnalysisTab::Conversations => conversations_table(
                    session.flows.snapshot(),
                    self.analysis_page,
                    cx.weak_entity(),
                ),
                AnalysisTab::Endpoints => {
                    endpoints_table(&snapshot, self.analysis_page, cx.weak_entity())
                }
                AnalysisTab::Statistics => {
                    let has_filtered = session.filtered_statistics.is_some();
                    let scope = if session.view.statistics_scope
                        == StatisticsScope::DisplayedPackets
                        && has_filtered
                    {
                        StatisticsScope::DisplayedPackets
                    } else {
                        StatisticsScope::AllPackets
                    };
                    if scope == StatisticsScope::DisplayedPackets {
                        let filtered = session
                            .filtered_statistics
                            .as_ref()
                            .map(StatisticsAggregator::snapshot)
                            .unwrap_or_default();
                        let flows = session
                            .filtered_flows
                            .as_ref()
                            .map(FlowAggregator::snapshot)
                            .unwrap_or_default();
                        statistics_view(&filtered, flows, scope, has_filtered, cx.weak_entity())
                    } else {
                        statistics_view(
                            &snapshot,
                            session.flows.snapshot(),
                            scope,
                            has_filtered,
                            cx.weak_entity(),
                        )
                    }
                }
            };
            div()
                .size_full()
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(self.interfaces_button(cx))
                        .child(Label::new(session.source.label()).secondary(format!(
                            "{} packets · {} bytes · {} conversations",
                            session.store.len(),
                            session.store.metadata().retained_bytes,
                            session.flows.len()
                        ))),
                )
                .child(self.query_bars(cx))
                .child(
                    div()
                        .w_full()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            div()
                                .flex()
                                .gap_2()
                                .child(
                                    Button::new("Save Capture As…")
                                        .size(ComponentSize::Small)
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.save_capture_as(
                                                ExportScope::EntireSession,
                                                true,
                                                cx,
                                            )
                                        })),
                                )
                                .child(
                                    Button::new("Export Displayed…")
                                        .size(ComponentSize::Small)
                                        .secondary()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.save_capture(ExportScope::DisplayedPackets, cx);
                                        })),
                                )
                                .child(
                                    Button::new("Export Selected…")
                                        .size(ComponentSize::Small)
                                        .secondary()
                                        .disabled(no_selection)
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.save_capture(ExportScope::SelectedPackets, cx);
                                        })),
                                ),
                        )
                        .child(tab_bar.flex_shrink_0()),
                )
                .child(analysis)
        } else {
            div()
                .size_full()
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div().w_full().flex().items_center().justify_between()
                    .child(div().when(self.active_session_id().is_some(), |actions| {
                        actions.child(Button::new("Return to Capture")
                            .size(ComponentSize::Small)
                            .secondary()
                            .on_click(cx.listener(|this, _, _, cx| this.return_to_capture(cx))))
                    }))
                    .child(
                        div()
                            .flex()
                            .gap_1()
                            .child(
                                Button::new("Open…")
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
                                        this.interfaces = this.services.interfaces.discover();
                                        cx.notify();
                                    })),
                            )
                            .when(can_recover, |actions| {
                                actions.child(
                                    Button::new("Recover")
                                        .size(ComponentSize::Small)
                                        .secondary()
                                        .on_click(cx.listener(|this, _, _, cx| {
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
                                    .disabled(!self.capture_capabilities.live_capture || self.interfaces.iter()
                                        .find(|interface| self.selected_interface.as_deref() == Some(interface.name.as_ref()))
                                        .is_some_and(|interface| interface.capture_unavailable_reason.is_some()))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.request_toggle_capture(window, cx);
                                    })),
                            ),
                    ),
                )
                .child(self.capture_options(cx))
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
                .when(
                    !self.settings_file.settings.recent_files.is_empty(),
                    |home| {
                        home.child(
                            div()
                                .flex()
                                .items_center()
                                .gap_1()
                                .child(Label::new("Recent captures"))
                                .children(
                                    self.settings_file
                                        .settings
                                        .recent_files
                                        .iter()
                                        .take(4)
                                        .cloned()
                                        .enumerate()
                                        .map(|(index, path)| {
                                            let label = path
                                                .file_name()
                                                .and_then(|name| name.to_str())
                                                .unwrap_or("Capture")
                                                .to_owned();
                                            Button::new(label)
                                                .id(format!("recent-capture-{index}"))
                                                .size(ComponentSize::Small)
                                                .secondary()
                                                .on_click(cx.listener(move |this, _, window, cx| {
                                                    this.request_open_capture_path(path.clone(), window, cx);
                                                }))
                                        }),
                                ),
                        )
                    },
                )
                .child(
                    CompactTable::new("interface-list", vec![
                            DataColumn::new("name", "Interface").width(190.0),
                            DataColumn::new("state", "State").width(90.0),
                            DataColumn::new("default", "Route").width(90.0),
                            DataColumn::new("addresses", "Addresses").width(360.0),
                            DataColumn::new("mac", "MAC").width(160.0),
                            DataColumn::new("mtu", "MTU").width(80.0),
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
                this.interfaces = this.services.interfaces.discover();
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
                let focus = this.packet_search_input.read(cx).focus_handle(cx);
                window.focus(&focus, cx);
            }))
            .on_action(cx.listener(|this, _: &JumpToLatest, _, cx| {
                if let Some(session) = &mut this.live_session {
                    session.view.follow_mode = FollowMode::FollowingTail;
                }
                this.packet_scroll.scroll_to_bottom();
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ShowSettings, _, cx| {
                this.utility_view = Some(UtilityView::Settings);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ShowDiagnostics, _, cx| {
                this.utility_view = Some(UtilityView::Diagnostics);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ShowFilterHelp, _, cx| {
                this.utility_view = Some(UtilityView::FilterHelp);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ShowAbout, _, cx| {
                this.utility_view = Some(UtilityView::About);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &CloseUtilityView, _, cx| {
                this.utility_view = None;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ShowPackets, _, cx| {
                this.utility_view = None;
                this.set_analysis_tab(AnalysisTab::Packets);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ShowConversations, _, cx| {
                this.utility_view = None;
                this.set_analysis_tab(AnalysisTab::Conversations);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ShowEndpoints, _, cx| {
                this.utility_view = None;
                this.set_analysis_tab(AnalysisTab::Endpoints);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &ShowStatistics, _, cx| {
                this.utility_view = None;
                this.set_analysis_tab(AnalysisTab::Statistics);
                cx.notify();
            }));
        #[cfg(not(target_os = "macos"))]
        let mut root = root;
        let mut content = div().flex().flex_col().flex_1().min_h_0().p_3().gap_2();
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
                            .accessibility(
                                AccessibilityProps::new(Role::Status).label(footer_status.clone()),
                            )
                            .child(Label::new(footer_status).muted(true)),
                    )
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

impl gpui::Focusable for NexrayRoot {
    fn focus_handle(&self, _cx: &gpui::App) -> gpui::FocusHandle {
        self.workspace_focus.clone()
    }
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

#[cfg(test)]
mod tests {
    use super::*;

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
            let directory =
                PathBuf::from(std::env::var_os("NEXRAY_QA_DIRECTORY").expect("directory"));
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
    use bytes::Bytes;
    use nexray_core::{
        CaptureTimestamp, EndpointSummary, PacketParseStatus, PacketRecord, PacketSummary,
        ProtocolId,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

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
            let (_, writer) = create_recovery_writer_in(directory.path(), CaptureSessionId::new())
                .expect("writer");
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
            key: nexray_flow::FlowKey {
                transport: nexray_flow::TransportProtocol::Tcp,
                endpoint_a: nexray_flow::SocketEndpoint {
                    address: "192.0.2.1".parse().expect("address"),
                    port: 443,
                },
                endpoint_b: nexray_flow::SocketEndpoint {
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
            tcp: Some(nexray_flow::TcpFlowState::default()),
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
        assert!((compact.0 - 330.20).abs() < 0.01);
        assert!((compact.1 - 268.80).abs() < 0.01);
        assert!((tall.0 - 539.00).abs() < 0.01);
        assert!((tall.1 - 420.00).abs() < 0.01);
    }

    #[test]
    fn packet_workspace_reserves_dynamic_query_rows() {
        assert_eq!(query_bar_extra_height(false, false), 0.0);
        assert_eq!(query_bar_extra_height(true, false), 32.0);
        assert_eq!(query_bar_extra_height(false, true), 28.0);
        assert_eq!(query_bar_extra_height(true, true), 60.0);

        let base = packet_workspace_dimensions(1_180.0, 42, 0.0);
        let with_recent_filters = packet_workspace_dimensions(1_180.0, 42, 32.0);
        assert!(with_recent_filters.0 < base.0);
        assert!(with_recent_filters.1 < base.1);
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
        nexray_file::save_atomic(&path, CaptureFileFormat::PcapNg, selected)
            .expect("save selected");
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

        let first =
            find_summary_match(&rows, "tcp", None, SearchDirection::Next).expect("first match");
        assert_eq!(
            (first.packet_id, first.match_ordinal, first.match_count),
            (PacketId(1), 1, 2)
        );
        let second = find_summary_match(&rows, "TCP", Some(first.packet_id), SearchDirection::Next)
            .expect("second match");
        assert_eq!((second.packet_id, second.match_ordinal), (PacketId(3), 2));
        let wrapped =
            find_summary_match(&rows, "tcp", Some(second.packet_id), SearchDirection::Next)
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
            .map(|index| nexray_stats::TimeBucket {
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
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00, 0x45, 0, 0, 40, 0, 1, 0x40, 0, 64, 6,
            0, 0, 192, 168, 1, 1, 192, 168, 1, 2, 0x01, 0xbb, 0xcb, 0xb0, 0, 0, 0, 1, 0, 0, 0, 0,
            0x50, 0x02, 0x20, 0, 0, 0, 0, 0,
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
        let mut session =
            SessionModel::open(&path, RetentionPolicy::Unlimited).expect("open capture");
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
}
