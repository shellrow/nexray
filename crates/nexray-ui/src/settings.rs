use super::theme::night_theme;
use directories::ProjectDirs;
use guic::prelude::{Theme, ThemeContextExt as _};
use nexray_core::RetentionPolicy;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum ThemePreference {
    Light,
    Dark,
    #[default]
    System,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum TimeDisplayMode {
    #[default]
    Relative,
    Delta,
    Local,
    Utc,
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
    pub(super) const fn index(self) -> usize {
        self as usize
    }

    pub(super) const fn label(self) -> &'static str {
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
    pub(super) const fn width(self, column: PacketColumn) -> Option<u16> {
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

pub(super) fn system_is_dark(appearance: gpui::WindowAppearance) -> bool {
    matches!(
        appearance,
        gpui::WindowAppearance::Dark | gpui::WindowAppearance::VibrantDark
    )
}

pub(super) fn apply_theme_preference(preference: ThemePreference, cx: &mut gpui::App) {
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

pub(super) fn project_dirs() -> Option<ProjectDirs> {
    ProjectDirs::from("com", "foctal", "nexray")
}

// Builds before the first release used a different settings and recovery location.
pub(super) fn prerelease_dirs() -> Option<ProjectDirs> {
    ProjectDirs::from("dev", "shellrow", "Nexray")
}

pub(super) fn settings_path() -> Option<PathBuf> {
    project_dirs()
        .map(|directories| directories.config_dir().join("settings.json"))
        .filter(|path| path.is_absolute())
}

// Save to the current path even when reading settings from a pre-release build.
pub(super) fn settings_read_path(current: &Path) -> PathBuf {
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
pub(super) fn open_regular_file(path: &Path) -> std::io::Result<fs::File> {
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

pub(super) fn require_regular_file(metadata: &fs::Metadata) -> std::io::Result<()> {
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

pub(super) fn load_settings_with_recovery(path: Option<&Path>) -> (SettingsFile, Option<String>) {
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

pub(super) fn remember_recent<T: Eq + Clone>(items: &mut Vec<T>, value: T, limit: usize) {
    items.retain(|item| item != &value);
    items.insert(0, value);
    items.truncate(limit);
}
