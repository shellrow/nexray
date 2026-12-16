use super::settings::load_settings_with_recovery;
use super::{CaptureSessionViewState, SessionModel, SettingsError, SettingsFile};
use nexray_capture::{
    CaptureConfig, CaptureController, CaptureError, CaptureHandle, NexrayInterface,
    discover_interfaces,
};
use nexray_core::{
    CancellationToken, CaptureFileFormat, CaptureSessionId, PacketId, PacketRecord, RetentionPolicy,
};
use nexray_file::{CaptureFileError, SaveProgress, save_atomic_cancellable};
use std::path::Path;
use std::sync::Arc;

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
pub(super) struct DefaultSessionService;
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
