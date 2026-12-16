use super::pcapng::{InterfaceInfo, PcapNgState, parse_interface_description, validate_options};
use super::{CaptureFileError, Endian, MAX_CAPTURED_PACKET, MAX_INTERFACES};
use nexray_core::{
    CancellationToken, CaptureFileFormat, PacketRecord, PcapNgInterfaceMetadata,
    SessionInterfaceId, TimestampResolution,
};
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::sync::Arc;
use tempfile::NamedTempFile;

fn validate_output_packet(packet: &PacketRecord) -> Result<(), CaptureFileError> {
    if packet.bytes.len() > MAX_CAPTURED_PACKET
        || packet.bytes.len() != packet.captured_len as usize
        || packet.captured_len > packet.original_len
    {
        return Err(CaptureFileError::Malformed("invalid output packet length"));
    }
    Ok(())
}

/// Writes Ethernet packets as little-endian pcap with nanosecond timestamps.
/// Pcapng interface metadata and packet options are not preserved.
pub fn write_pcap(
    writer: impl Write,
    packets: impl IntoIterator<Item = PacketRecord>,
) -> Result<(), CaptureFileError> {
    write_pcap_controlled(writer, packets, None, |_| {})
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SaveProgress {
    pub packets_written: u64,
    pub captured_bytes_written: u64,
}

fn write_pcap_controlled(
    writer: impl Write,
    packets: impl IntoIterator<Item = PacketRecord>,
    cancellation: Option<&CancellationToken>,
    mut progress: impl FnMut(SaveProgress),
) -> Result<(), CaptureFileError> {
    let mut writer = BufWriter::new(writer);
    writer.write_all(&[0x4d, 0x3c, 0xb2, 0xa1])?;
    writer.write_all(&2_u16.to_le_bytes())?;
    writer.write_all(&4_u16.to_le_bytes())?;
    writer.write_all(&[0; 8])?;
    writer.write_all(&(MAX_CAPTURED_PACKET as u32).to_le_bytes())?;
    writer.write_all(&1_u32.to_le_bytes())?;
    let mut state = SaveProgress::default();
    for packet in packets {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(CaptureFileError::Cancelled);
        }
        validate_output_packet(&packet)?;
        let seconds = packet.timestamp.unix_nanos.div_euclid(1_000_000_000);
        let nanos = packet.timestamp.unix_nanos.rem_euclid(1_000_000_000);
        let seconds = u32::try_from(seconds).map_err(|_| {
            CaptureFileError::Malformed("pcap timestamp is outside the supported range")
        })?;
        let nanos =
            u32::try_from(nanos).map_err(|_| CaptureFileError::Malformed("timestamp overflow"))?;
        writer.write_all(&seconds.to_le_bytes())?;
        writer.write_all(&nanos.to_le_bytes())?;
        writer.write_all(&packet.captured_len.to_le_bytes())?;
        writer.write_all(&packet.original_len.to_le_bytes())?;
        writer.write_all(&packet.bytes)?;
        state.packets_written = state.packets_written.saturating_add(1);
        state.captured_bytes_written = state
            .captured_bytes_written
            .saturating_add(u64::from(packet.captured_len));
        progress(state);
    }
    writer.flush()?;
    Ok(())
}

/// Writes pcapng packets, preserving source interface and packet metadata when present.
pub fn write_pcapng(
    writer: impl Write,
    packets: impl IntoIterator<Item = PacketRecord>,
) -> Result<(), CaptureFileError> {
    write_pcapng_controlled(writer, packets, None, |_| {})
}

fn write_pcapng_controlled(
    writer: impl Write,
    packets: impl IntoIterator<Item = PacketRecord>,
    cancellation: Option<&CancellationToken>,
    mut progress: impl FnMut(SaveProgress),
) -> Result<(), CaptureFileError> {
    let mut writer = BufWriter::new(writer);
    write_pcapng_section_header(&mut writer)?;
    let mut interfaces = PcapNgWriteState::default();
    let mut state = SaveProgress::default();
    for packet in packets {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(CaptureFileError::Cancelled);
        }
        write_pcapng_packet(&mut writer, &packet, &mut interfaces)?;
        state.packets_written = state.packets_written.saturating_add(1);
        state.captured_bytes_written = state
            .captured_bytes_written
            .saturating_add(u64::from(packet.captured_len));
        progress(state);
    }
    writer.flush()?;
    Ok(())
}

fn write_pcapng_section_header(writer: &mut impl Write) -> Result<(), CaptureFileError> {
    writer.write_all(&0x0a0d0d0a_u32.to_le_bytes())?;
    writer.write_all(&28_u32.to_le_bytes())?;
    writer.write_all(&0x1a2b3c4d_u32.to_le_bytes())?;
    writer.write_all(&1_u16.to_le_bytes())?;
    writer.write_all(&0_u16.to_le_bytes())?;
    writer.write_all(&u64::MAX.to_le_bytes())?;
    writer.write_all(&28_u32.to_le_bytes())?;
    Ok(())
}

fn write_interface_description(
    writer: &mut impl Write,
    resolution: TimestampResolution,
) -> Result<(), CaptureFileError> {
    let resolution_option = resolution_to_pcapng_option(resolution).ok_or(
        CaptureFileError::Malformed("timestamp resolution cannot be represented in pcapng"),
    )?;
    writer.write_all(&1_u32.to_le_bytes())?;
    writer.write_all(&32_u32.to_le_bytes())?;
    writer.write_all(&1_u16.to_le_bytes())?;
    writer.write_all(&0_u16.to_le_bytes())?;
    writer.write_all(&(MAX_CAPTURED_PACKET as u32).to_le_bytes())?;
    writer.write_all(&9_u16.to_le_bytes())?;
    writer.write_all(&1_u16.to_le_bytes())?;
    writer.write_all(&[resolution_option, 0, 0, 0])?;
    writer.write_all(&0_u16.to_le_bytes())?;
    writer.write_all(&0_u16.to_le_bytes())?;
    writer.write_all(&32_u32.to_le_bytes())?;
    Ok(())
}

fn resolution_to_pcapng_option(resolution: TimestampResolution) -> Option<u8> {
    (0..=19)
        .find(|power| 10_u64.checked_pow(u32::from(*power)) == Some(resolution.units_per_second))
        .or_else(|| {
            (0..=63).find_map(|power| {
                (2_u64.checked_pow(u32::from(power)) == Some(resolution.units_per_second))
                    .then_some(power | 0x80)
            })
        })
}

#[derive(Default)]
struct PcapNgWriteState {
    interfaces: HashMap<OutputInterfaceKey, (u32, InterfaceInfo)>,
    endian: Endian,
    metadata_bytes: usize,
}

#[derive(Eq, Hash, PartialEq)]
struct OutputInterfaceKey {
    id: Option<SessionInterfaceId>,
    resolution: u64,
    metadata: Option<Arc<PcapNgInterfaceMetadata>>,
}

fn write_pcapng_packet(
    writer: &mut impl Write,
    packet: &PacketRecord,
    state: &mut PcapNgWriteState,
) -> Result<(), CaptureFileError> {
    validate_output_packet(packet)?;
    let resolution = packet
        .source_timestamp_resolution
        .unwrap_or(TimestampResolution::NANOSECONDS);
    let metadata = packet.pcapng.as_deref();
    let endian = if metadata.is_some_and(|metadata| metadata.interface.big_endian) {
        Endian::Big
    } else {
        Endian::Little
    };
    if state.endian != endian {
        write_section_header(writer, endian)?;
        state.interfaces.clear();
        state.metadata_bytes = 0;
        state.endian = endian;
    }
    let key = OutputInterfaceKey {
        id: packet.source_interface,
        resolution: resolution.units_per_second,
        metadata: metadata.map(|metadata| Arc::clone(&metadata.interface)),
    };
    if !state.interfaces.contains_key(&key) {
        if state.interfaces.len() >= MAX_INTERFACES {
            return Err(CaptureFileError::Malformed(
                "output interface limit exceeded",
            ));
        }
        let interface = state.interfaces.len() as u32;
        let description = if let Some(metadata) = metadata {
            metadata.interface.description.to_vec()
        } else {
            let mut block = Vec::new();
            write_interface_description(&mut block, resolution)?;
            block[8..block.len() - 4].to_vec()
        };
        let mut validation = PcapNgState {
            remaining_section_bytes: None,
            endian,
            interfaces: Vec::new(),
            next_session_interface_id: 0,
            metadata_bytes: state.metadata_bytes,
        };
        parse_interface_description(&description, &mut validation)?;
        let info = validation
            .interfaces
            .pop()
            .ok_or(CaptureFileError::Malformed("missing output interface"))?;
        if info.timestamp_denominator != resolution.units_per_second {
            return Err(CaptureFileError::Malformed(
                "source timestamp resolution was modified",
            ));
        }
        state.metadata_bytes = validation.metadata_bytes;
        write_block(writer, 1, &description, endian)?;
        state.interfaces.insert(key, (interface, info));
    }
    let key = OutputInterfaceKey {
        id: packet.source_interface,
        resolution: resolution.units_per_second,
        metadata: metadata.map(|metadata| Arc::clone(&metadata.interface)),
    };
    let (interface, info) = state
        .interfaces
        .get(&key)
        .ok_or(CaptureFileError::Malformed("missing output interface"))?;
    if info.snaplen != 0 && packet.captured_len > info.snaplen {
        return Err(CaptureFileError::Malformed(
            "output exceeds source snapshot length",
        ));
    }
    let options = metadata.map_or(&[][..], |metadata| metadata.options.as_ref());
    validate_options(options, endian)?;
    let captured = packet.bytes.len();
    let padded = captured
        .checked_add(3)
        .map(|value| value & !3)
        .ok_or(CaptureFileError::Malformed("packet length overflow"))?;
    let total = 32_usize
        .checked_add(padded)
        .and_then(|total| total.checked_add(options.len()))
        .ok_or(CaptureFileError::Malformed("block length overflow"))?;
    let total_u32 = u32::try_from(total)
        .map_err(|_| CaptureFileError::Malformed("packet block is too large"))?;
    let timestamp = if let Some(metadata) = metadata {
        let canonical = i128::from(metadata.timestamp_units) * 1_000_000_000
            / i128::from(info.timestamp_denominator)
            + i128::from(info.timestamp_offset_seconds) * 1_000_000_000;
        if canonical != packet.timestamp.unix_nanos {
            return Err(CaptureFileError::Malformed("source timestamp was modified"));
        }
        metadata.timestamp_units
    } else {
        let nanos = u128::try_from(packet.timestamp.unix_nanos).map_err(|_| {
            CaptureFileError::Malformed("negative timestamps require source metadata")
        })?;
        nanos
            .checked_mul(u128::from(resolution.units_per_second))
            .and_then(|value| value.checked_add(500_000_000))
            .map(|value| value / 1_000_000_000)
            .and_then(|value| u64::try_from(value).ok())
            .ok_or(CaptureFileError::Malformed("timestamp units overflow"))?
    };
    for value in [
        6,
        total_u32,
        *interface,
        (timestamp >> 32) as u32,
        timestamp as u32,
        packet.captured_len,
        packet.original_len,
    ] {
        write_u32(writer, value, endian)?;
    }
    writer.write_all(&packet.bytes)?;
    writer.write_all(&[0; 3][..padded - captured])?;
    writer.write_all(options)?;
    write_u32(writer, total_u32, endian)?;
    Ok(())
}

fn write_u32(writer: &mut impl Write, value: u32, endian: Endian) -> io::Result<()> {
    writer.write_all(&match endian {
        Endian::Little => value.to_le_bytes(),
        Endian::Big => value.to_be_bytes(),
    })
}

fn write_block(writer: &mut impl Write, kind: u32, body: &[u8], endian: Endian) -> io::Result<()> {
    let length = u32::try_from(body.len() + 12).map_err(|_| io::Error::other("block too large"))?;
    write_u32(writer, kind, endian)?;
    write_u32(writer, length, endian)?;
    writer.write_all(body)?;
    write_u32(writer, length, endian)
}

fn write_section_header(writer: &mut impl Write, endian: Endian) -> io::Result<()> {
    let mut body = Vec::new();
    write_u32(&mut body, 0x1a2b3c4d, endian)?;
    body.extend_from_slice(&match endian {
        Endian::Little => [1, 0, 0, 0],
        Endian::Big => [0, 1, 0, 0],
    });
    body.extend_from_slice(&[0xff; 8]);
    write_block(writer, 0x0a0d0d0a, &body, endian)
}

pub struct PcapNgStreamWriter<W: Write> {
    writer: BufWriter<W>,
    packets_since_flush: usize,
    interfaces: PcapNgWriteState,
}

impl<W: Write> PcapNgStreamWriter<W> {
    pub fn new(writer: W) -> Result<Self, CaptureFileError> {
        let mut writer = BufWriter::new(writer);
        write_pcapng_section_header(&mut writer)?;
        writer.flush()?;
        Ok(Self {
            writer,
            packets_since_flush: 0,
            interfaces: PcapNgWriteState::default(),
        })
    }

    pub fn write_packet(&mut self, packet: &PacketRecord) -> Result<(), CaptureFileError> {
        write_pcapng_packet(&mut self.writer, packet, &mut self.interfaces)?;
        self.packets_since_flush = self.packets_since_flush.saturating_add(1);
        if self.packets_since_flush >= 256 {
            self.flush()?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> Result<(), CaptureFileError> {
        self.writer.flush()?;
        self.packets_since_flush = 0;
        Ok(())
    }
}

/// Writes a capture to a temporary file, flushes it, and replaces the destination.
///
/// [`CaptureFileError::Durability`] means replacement succeeded but synchronizing
/// the parent directory failed. Other errors leave an existing destination intact.
pub fn save_atomic(
    path: &Path,
    format: CaptureFileFormat,
    packets: impl IntoIterator<Item = PacketRecord>,
) -> Result<(), CaptureFileError> {
    save_atomic_cancellable(path, format, packets, &CancellationToken::default(), |_| {})
}

/// Saves with progress callbacks and cancellation checks before each packet and replacement.
/// See [`save_atomic`] for replacement and durability behavior.
pub fn save_atomic_cancellable(
    path: &Path,
    format: CaptureFileFormat,
    packets: impl IntoIterator<Item = PacketRecord>,
    cancellation: &CancellationToken,
    progress: impl FnMut(SaveProgress),
) -> Result<(), CaptureFileError> {
    if cancellation.is_cancelled() {
        return Err(CaptureFileError::Cancelled);
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    match fs::metadata(path) {
        Ok(metadata) if !metadata.is_file() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a regular file destination",
            )
            .into());
        }
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error.into()),
        _ => {}
    }
    fs::create_dir_all(parent)?;
    let mut temporary = NamedTempFile::new_in(parent)?;
    match format {
        CaptureFileFormat::Pcap => {
            write_pcap_controlled(
                temporary.as_file_mut(),
                packets,
                Some(cancellation),
                progress,
            )?;
        }
        CaptureFileFormat::PcapNg => write_pcapng_controlled(
            temporary.as_file_mut(),
            packets,
            Some(cancellation),
            progress,
        )?,
    }
    temporary.as_file_mut().sync_all()?;
    if cancellation.is_cancelled() {
        return Err(CaptureFileError::Cancelled);
    }
    temporary
        .persist(path)
        .map_err(|error| CaptureFileError::Io(error.error))?;
    sync_parent_directory(parent)?;
    Ok(())
}

#[cfg(unix)]
fn sync_parent_directory(parent: &Path) -> Result<(), CaptureFileError> {
    fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(CaptureFileError::Durability)?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_parent_directory(_parent: &Path) -> Result<(), CaptureFileError> {
    Ok(())
}
