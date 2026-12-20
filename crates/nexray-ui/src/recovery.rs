use super::settings::{open_regular_file, prerelease_dirs, project_dirs, require_regular_file};
use nexray_core::CaptureSessionId;
use nexray_file::{CaptureFileError, CaptureReader, PcapNgStreamWriter};
use std::fs;
use std::path::{Path, PathBuf};

const MAX_RECOVERY_BYTES: u64 = 256 * 1024 * 1024;

pub(super) struct RecoveryFile {
    pub(super) file: fs::File,
    pub(super) remaining: u64,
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

pub(super) type RecoveryWriter = PcapNgStreamWriter<RecoveryFile>;

pub(super) fn recovery_directory() -> Option<PathBuf> {
    project_dirs()
        .map(|directories| directories.data_local_dir().join("recovery"))
        .filter(|path| path.is_absolute())
}

pub(super) fn create_recovery_writer(
    session_id: CaptureSessionId,
) -> Result<(Option<PathBuf>, Option<RecoveryWriter>), CaptureFileError> {
    let Some(directory) = recovery_directory() else {
        return Ok((None, None));
    };
    create_recovery_writer_in(&directory, session_id)
}

pub(super) fn create_recovery_writer_in(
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

pub(super) fn discover_recovery_files() -> Vec<PathBuf> {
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

pub(super) fn discover_recovery_files_in(directory: &Path) -> Vec<PathBuf> {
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

pub(super) fn same_capture_path(left: &Path, right: &Path) -> bool {
    left == right
        || fs::canonicalize(left)
            .ok()
            .zip(fs::canonicalize(right).ok())
            .is_some_and(|(left, right)| left == right)
}

pub(super) fn remove_recovery_after_save(recovery: &Path, destination: &Path) {
    // Resolve directory aliases before cleanup. If resolution fails, retaining
    // an extra recovery is safer than unlinking a potentially saved capture.
    if let (Ok(resolved_recovery), Ok(resolved_destination)) =
        (fs::canonicalize(recovery), fs::canonicalize(destination))
        && resolved_recovery != resolved_destination
    {
        let _ = fs::remove_file(recovery);
    }
}
