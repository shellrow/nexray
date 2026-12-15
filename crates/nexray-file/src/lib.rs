//! Streaming pcap and pcapng import/export.
//!
//! [`CaptureReader`] accepts Ethernet captures and yields one [`IngressPacket`]
//! at a time. Each record is size-limited, but callers must bound total memory
//! when retaining multiple packets. Keep the ingress metadata when constructing
//! [`PacketRecord`] values to preserve pcapng interfaces and timestamps on export.
//!
//! ```no_run
//! use std::fs::File;
//! use nexray_file::CaptureReader;
//!
//! let mut reader = CaptureReader::new(File::open("capture.pcapng")?)?;
//! let mut count = 0_u64;
//! while reader.next_packet()?.is_some() {
//!     count += 1;
//! }
//! println!("{count} packets");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::collections::HashMap;
use std::fs;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use nexray_core::{
    CancellationToken, CaptureFileFormat, CaptureTimestamp, IngressPacket, PacketRecord,
    PcapNgInterfaceMetadata, PcapNgPacketMetadata, SessionInterfaceId, TimestampResolution,
};
use tempfile::NamedTempFile;
use thiserror::Error;

const MAX_CAPTURED_PACKET: usize = 64 * 1024 * 1024;
const MAX_INTERFACES: usize = 65_536;
const MAX_METADATA_BYTES: usize = 64 * 1024;
const MAX_SECTION_METADATA_BYTES: usize = 16 * 1024 * 1024;
const MAX_BLOCK_SIZE: usize = MAX_CAPTURED_PACKET + MAX_METADATA_BYTES + 32;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Endian {
    #[default]
    Little,
    Big,
}

#[derive(Debug, Error)]
pub enum CaptureFileError {
    #[error("capture file I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("capture file header is truncated")]
    TruncatedHeader,
    #[error("capture format is unsupported")]
    Unsupported,
    #[error("capture file is malformed: {0}")]
    Malformed(&'static str),
    #[error("capture was replaced, but directory durability could not be confirmed: {0}")]
    Durability(#[source] io::Error),
    #[error("capture operation was cancelled")]
    Cancelled,
}

impl CaptureFileError {
    /// Whether a crash may have interrupted the final record write.
    pub fn is_truncated_record(&self) -> bool {
        matches!(self, Self::Malformed(message) if message.starts_with("truncated "))
            || matches!(self, Self::Io(error) if error.kind() == io::ErrorKind::UnexpectedEof)
    }
}

#[derive(Debug)]
struct PcapState {
    endian: Endian,
    nanos: bool,
    snaplen: u32,
}

#[derive(Clone, Debug)]
struct InterfaceInfo {
    session_id: SessionInterfaceId,
    timestamp_denominator: u64,
    timestamp_offset_seconds: i64,
    snaplen: u32,
    metadata: Arc<PcapNgInterfaceMetadata>,
}

#[derive(Debug)]
struct PcapNgState {
    remaining_section_bytes: Option<u64>,
    endian: Endian,
    interfaces: Vec<InterfaceInfo>,
    next_session_interface_id: u64,
    metadata_bytes: usize,
}

#[derive(Debug)]
enum ReaderState {
    Pcap(PcapState),
    PcapNg(PcapNgState),
}

pub struct CaptureReader<R> {
    reader: BufReader<R>,
    state: ReaderState,
    finished: bool,
}

impl<R: Read> CaptureReader<R> {
    pub fn new(reader: R) -> Result<Self, CaptureFileError> {
        let mut reader = BufReader::new(reader);
        let mut prefix = [0_u8; 4];
        reader.read_exact(&mut prefix).map_err(|error| {
            if error.kind() == io::ErrorKind::UnexpectedEof {
                CaptureFileError::TruncatedHeader
            } else {
                error.into()
            }
        })?;
        let state = match prefix {
            [0xd4, 0xc3, 0xb2, 0xa1] => {
                ReaderState::Pcap(read_pcap_header(&mut reader, Endian::Little, false)?)
            }
            [0xa1, 0xb2, 0xc3, 0xd4] => {
                ReaderState::Pcap(read_pcap_header(&mut reader, Endian::Big, false)?)
            }
            [0x4d, 0x3c, 0xb2, 0xa1] => {
                ReaderState::Pcap(read_pcap_header(&mut reader, Endian::Little, true)?)
            }
            [0xa1, 0xb2, 0x3c, 0x4d] => {
                ReaderState::Pcap(read_pcap_header(&mut reader, Endian::Big, true)?)
            }
            [0x0a, 0x0d, 0x0d, 0x0a] => ReaderState::PcapNg(read_pcapng_header(&mut reader)?),
            _ => return Err(CaptureFileError::Unsupported),
        };
        Ok(Self {
            reader,
            state,
            finished: false,
        })
    }

    pub fn format(&self) -> CaptureFileFormat {
        match self.state {
            ReaderState::Pcap(_) => CaptureFileFormat::Pcap,
            ReaderState::PcapNg(_) => CaptureFileFormat::PcapNg,
        }
    }

    /// Reads the next packet, returning `None` at the end of the capture.
    pub fn next_packet(&mut self) -> Result<Option<IngressPacket>, CaptureFileError> {
        self.next_packet_inner(None)
    }

    /// Reads the next packet, checking cancellation between file blocks.
    pub fn next_packet_cancellable(
        &mut self,
        cancellation: &CancellationToken,
    ) -> Result<Option<IngressPacket>, CaptureFileError> {
        self.next_packet_inner(Some(cancellation))
    }

    fn next_packet_inner(
        &mut self,
        cancellation: Option<&CancellationToken>,
    ) -> Result<Option<IngressPacket>, CaptureFileError> {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(CaptureFileError::Cancelled);
        }
        if self.finished {
            return Ok(None);
        }
        let result = match &mut self.state {
            ReaderState::Pcap(state) => read_pcap_packet(&mut self.reader, state),
            ReaderState::PcapNg(state) => read_pcapng_packet(&mut self.reader, state, cancellation),
        }?;
        if result.is_none() {
            self.finished = true;
        }
        Ok(result)
    }

    /// Collects all packets without a total memory limit. For untrusted or large
    /// files, use [`Self::next_packet_cancellable`] and enforce a caller-owned budget.
    pub fn read_all(
        mut self,
        cancellation: &CancellationToken,
    ) -> Result<Vec<IngressPacket>, CaptureFileError> {
        let mut packets = Vec::new();
        while !cancellation.is_cancelled() {
            match self.next_packet_cancellable(cancellation)? {
                Some(packet) => packets.push(packet),
                None => return Ok(packets),
            }
        }
        Err(CaptureFileError::Cancelled)
    }
}

fn read_pcap_header(
    reader: &mut impl Read,
    endian: Endian,
    nanos: bool,
) -> Result<PcapState, CaptureFileError> {
    let mut header = [0_u8; 20];
    reader.read_exact(&mut header).map_err(map_header_error)?;
    let major = u16_at(&header[0..2], endian);
    let link_type = u32_at(&header[16..20], endian);
    if major != 2 || u16_at(&header[2..4], endian) != 4 {
        return Err(CaptureFileError::Unsupported);
    }
    if link_type != 1 {
        return Err(CaptureFileError::Unsupported);
    }
    let snaplen = u32_at(&header[12..16], endian);
    if snaplen == 0 {
        return Err(CaptureFileError::Malformed("zero pcap snapshot length"));
    }
    Ok(PcapState {
        endian,
        nanos,
        snaplen,
    })
}

fn read_pcap_packet(
    reader: &mut impl Read,
    state: &PcapState,
) -> Result<Option<IngressPacket>, CaptureFileError> {
    let Some(header) = read_optional_exact::<16>(reader)? else {
        return Ok(None);
    };
    let seconds = u32_at(&header[0..4], state.endian);
    let fraction = u32_at(&header[4..8], state.endian);
    let captured_len = usize::try_from(u32_at(&header[8..12], state.endian))
        .map_err(|_| CaptureFileError::Malformed("captured length does not fit memory"))?;
    let original_len = u32_at(&header[12..16], state.endian);
    if captured_len > MAX_CAPTURED_PACKET
        || captured_len > original_len as usize
        || captured_len > state.snaplen as usize
    {
        return Err(CaptureFileError::Malformed("invalid pcap packet length"));
    }
    let nanos = if state.nanos {
        fraction
    } else {
        fraction
            .checked_mul(1_000)
            .ok_or(CaptureFileError::Malformed("timestamp overflow"))?
    };
    let timestamp = CaptureTimestamp::from_unix_parts(i64::from(seconds), nanos)
        .ok_or(CaptureFileError::Malformed("invalid timestamp fraction"))?;
    let mut bytes = vec![0_u8; captured_len];
    reader
        .read_exact(&mut bytes)
        .map_err(|error| truncated(error, "truncated pcap packet"))?;
    Ok(Some(IngressPacket {
        source_interface: Some(SessionInterfaceId(0)),
        source_timestamp_resolution: Some(if state.nanos {
            TimestampResolution::NANOSECONDS
        } else {
            TimestampResolution::MICROSECONDS
        }),
        timestamp,
        pcapng: None,
        original_len,
        bytes: Bytes::from(bytes),
    }))
}

fn read_pcapng_header(reader: &mut impl Read) -> Result<PcapNgState, CaptureFileError> {
    let mut first = [0_u8; 8];
    reader.read_exact(&mut first).map_err(map_header_error)?;
    let endian = match &first[4..8] {
        [0x4d, 0x3c, 0x2b, 0x1a] => Endian::Little,
        [0x1a, 0x2b, 0x3c, 0x4d] => Endian::Big,
        _ => {
            return Err(CaptureFileError::Malformed(
                "invalid pcapng byte-order magic",
            ));
        }
    };
    let total_len = usize::try_from(u32_at(&first[0..4], endian))
        .map_err(|_| CaptureFileError::Malformed("section length overflow"))?;
    if !(28..=MAX_BLOCK_SIZE).contains(&total_len) || total_len % 4 != 0 {
        return Err(CaptureFileError::Malformed("invalid section header length"));
    }
    let mut rest = vec![0_u8; total_len - 12];
    reader
        .read_exact(&mut rest)
        .map_err(|error| truncated(error, "truncated section header"))?;
    verify_trailer(total_len, &rest, endian)?;
    // Historical 1.2 sections are wire-compatible with 1.0.
    if u16_at(&rest[0..2], endian) != 1 || !matches!(u16_at(&rest[2..4], endian), 0 | 2) {
        return Err(CaptureFileError::Unsupported);
    }
    let length = rest[4..12]
        .try_into()
        .map_err(|_| CaptureFileError::TruncatedHeader)?;
    let length = match endian {
        Endian::Little => i64::from_le_bytes(length),
        Endian::Big => i64::from_be_bytes(length),
    };
    if length != -1 && (length < 0 || length % 4 != 0) {
        return Err(CaptureFileError::Malformed("invalid pcapng section length"));
    }
    validate_options(&rest[12..rest.len() - 4], endian)?;
    Ok(PcapNgState {
        remaining_section_bytes: u64::try_from(length).ok(),
        endian,
        interfaces: Vec::new(),
        next_session_interface_id: 0,
        metadata_bytes: 0,
    })
}

fn read_pcapng_packet(
    reader: &mut impl Read,
    state: &mut PcapNgState,
    cancellation: Option<&CancellationToken>,
) -> Result<Option<IngressPacket>, CaptureFileError> {
    loop {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(CaptureFileError::Cancelled);
        }
        let header = read_optional_exact::<8>(reader)?;
        let new_section = header.is_some_and(|bytes| bytes[..4] == [0x0a, 0x0d, 0x0d, 0x0a]);
        if (header.is_none() || new_section)
            && state.remaining_section_bytes.is_some_and(|n| n != 0)
        {
            return Err(CaptureFileError::Malformed("truncated pcapng section"));
        }
        let Some(header) = header else {
            return Ok(None);
        };
        if new_section {
            // Replay the length so all section headers use the same validation.
            let mut next =
                read_pcapng_header(&mut header[4..].chain(&mut *reader)).map_err(|error| {
                    match error {
                        CaptureFileError::TruncatedHeader => {
                            CaptureFileError::Malformed("truncated section header")
                        }
                        other => other,
                    }
                })?;
            next.next_session_interface_id = state.next_session_interface_id;
            *state = next;
            continue;
        }
        let block_type = u32_at(&header[0..4], state.endian);
        let total_len = usize::try_from(u32_at(&header[4..8], state.endian))
            .map_err(|_| CaptureFileError::Malformed("block length overflow"))?;
        if !(12..=MAX_BLOCK_SIZE).contains(&total_len) || total_len % 4 != 0 {
            return Err(CaptureFileError::Malformed("invalid pcapng block length"));
        }
        if let Some(remaining) = &mut state.remaining_section_bytes {
            *remaining =
                remaining
                    .checked_sub(total_len as u64)
                    .ok_or(CaptureFileError::Malformed(
                        "block exceeds declared section length",
                    ))?;
        }
        let mut body = vec![0_u8; total_len - 8];
        reader
            .read_exact(&mut body)
            .map_err(|error| truncated(error, "truncated pcapng block"))?;
        verify_trailer(total_len, &body, state.endian)?;
        let payload = &body[..body.len() - 4];
        match block_type {
            1 => parse_interface_description(payload, state)?,
            6 => return parse_enhanced_packet(payload, state).map(Some),
            // Never silently omit packet-bearing blocks we cannot represent.
            2 | 3 => return Err(CaptureFileError::Unsupported),
            _ => {}
        }
    }
}

fn parse_interface_description(
    payload: &[u8],
    state: &mut PcapNgState,
) -> Result<(), CaptureFileError> {
    if payload.len() < 8 {
        return Err(CaptureFileError::Malformed("short interface description"));
    }
    if u16_at(&payload[0..2], state.endian) != 1 {
        return Err(CaptureFileError::Unsupported);
    }
    if state.interfaces.len() >= MAX_INTERFACES {
        return Err(CaptureFileError::Malformed(
            "pcapng interface limit exceeded",
        ));
    }
    validate_options(&payload[8..], state.endian)?;
    if payload.len() > MAX_METADATA_BYTES
        || state.metadata_bytes + payload.len() > MAX_SECTION_METADATA_BYTES
    {
        return Err(CaptureFileError::Malformed(
            "interface metadata budget exceeded",
        ));
    }
    state.metadata_bytes += payload.len();
    let snaplen = u32_at(&payload[4..8], state.endian);
    let mut timestamp_offset_seconds = 0;
    let mut denominator = 1_000_000_u64;
    let mut seen_offset = false;
    let mut seen_resolution = false;
    let mut cursor = 8;
    while cursor + 4 <= payload.len() {
        let code = u16_at(&payload[cursor..cursor + 2], state.endian);
        let length = usize::from(u16_at(&payload[cursor + 2..cursor + 4], state.endian));
        cursor += 4;
        let padded = length
            .checked_add(3)
            .map(|value| value & !3)
            .ok_or(CaptureFileError::Malformed("option length overflow"))?;
        if cursor + padded > payload.len() {
            return Err(CaptureFileError::Malformed(
                "invalid interface option length",
            ));
        }
        if code == 0 {
            if length != 0 {
                return Err(CaptureFileError::Malformed("invalid end-of-options length"));
            }
            break;
        }
        if code == 14 {
            if std::mem::replace(&mut seen_offset, true) {
                return Err(CaptureFileError::Malformed("duplicate timestamp offset"));
            }
            let value: [u8; 8] = payload[cursor..cursor + length]
                .try_into()
                .map_err(|_| CaptureFileError::Malformed("invalid timestamp offset length"))?;
            timestamp_offset_seconds = match state.endian {
                Endian::Little => i64::from_le_bytes(value),
                Endian::Big => i64::from_be_bytes(value),
            };
        }
        if code == 9 {
            if std::mem::replace(&mut seen_resolution, true) {
                return Err(CaptureFileError::Malformed(
                    "duplicate timestamp resolution",
                ));
            }
            if length != 1 {
                return Err(CaptureFileError::Malformed(
                    "invalid timestamp resolution length",
                ));
            }
            let resolution = payload[cursor];
            denominator = if resolution & 0x80 == 0 {
                10_u64
                    .checked_pow(u32::from(resolution))
                    .ok_or(CaptureFileError::Malformed("timestamp resolution overflow"))?
            } else {
                2_u64
                    .checked_pow(u32::from(resolution & 0x7f))
                    .ok_or(CaptureFileError::Malformed("timestamp resolution overflow"))?
            };
        }
        cursor += padded;
    }
    let session_id = SessionInterfaceId(state.next_session_interface_id);
    state.next_session_interface_id = state
        .next_session_interface_id
        .checked_add(1)
        .ok_or(CaptureFileError::Malformed("too many pcapng interfaces"))?;
    state.interfaces.push(InterfaceInfo {
        session_id,
        timestamp_denominator: denominator,
        timestamp_offset_seconds,
        snaplen,
        metadata: Arc::new(PcapNgInterfaceMetadata {
            big_endian: state.endian == Endian::Big,
            description: Bytes::copy_from_slice(payload),
        }),
    });
    Ok(())
}

fn parse_enhanced_packet(
    payload: &[u8],
    state: &PcapNgState,
) -> Result<IngressPacket, CaptureFileError> {
    if payload.len() < 20 {
        return Err(CaptureFileError::Malformed("short enhanced packet block"));
    }
    let interface = usize::try_from(u32_at(&payload[0..4], state.endian))
        .map_err(|_| CaptureFileError::Malformed("interface index overflow"))?;
    let info = state
        .interfaces
        .get(interface)
        .ok_or(CaptureFileError::Malformed(
            "packet references an unknown interface",
        ))?;
    let timestamp_units = (u64::from(u32_at(&payload[4..8], state.endian)) << 32)
        | u64::from(u32_at(&payload[8..12], state.endian));
    let captured_len = usize::try_from(u32_at(&payload[12..16], state.endian))
        .map_err(|_| CaptureFileError::Malformed("captured length overflow"))?;
    let original_len = u32_at(&payload[16..20], state.endian);
    if captured_len > MAX_CAPTURED_PACKET
        || captured_len > original_len as usize
        || (info.snaplen != 0 && captured_len > info.snaplen as usize)
        || 20 + ((captured_len + 3) & !3) > payload.len()
    {
        return Err(CaptureFileError::Malformed(
            "invalid enhanced packet length",
        ));
    }
    let unix_nanos = i128::from(timestamp_units)
        .checked_mul(1_000_000_000)
        .and_then(|value| value.checked_div(i128::from(info.timestamp_denominator)))
        .ok_or(CaptureFileError::Malformed("timestamp overflow"))?;
    let options = &payload[20 + ((captured_len + 3) & !3)..];
    validate_options(options, state.endian)?;
    Ok(IngressPacket {
        pcapng: Some(Arc::new(PcapNgPacketMetadata {
            interface: Arc::clone(&info.metadata),
            timestamp_units,
            options: Bytes::copy_from_slice(options),
        })),
        source_interface: Some(info.session_id),
        source_timestamp_resolution: TimestampResolution::new(info.timestamp_denominator),
        timestamp: CaptureTimestamp {
            unix_nanos: unix_nanos + i128::from(info.timestamp_offset_seconds) * 1_000_000_000,
        },
        original_len,
        bytes: Bytes::copy_from_slice(&payload[20..20 + captured_len]),
    })
}

fn validate_options(options: &[u8], endian: Endian) -> Result<(), CaptureFileError> {
    if options.len() > MAX_METADATA_BYTES {
        return Err(CaptureFileError::Malformed(
            "option metadata budget exceeded",
        ));
    }
    let mut cursor = 0;
    while cursor < options.len() {
        if options.len() - cursor < 4 {
            return Err(CaptureFileError::Malformed("incomplete option header"));
        }
        let code = u16_at(&options[cursor..cursor + 2], endian);
        let length = u16_at(&options[cursor + 2..cursor + 4], endian) as usize;
        cursor += 4;
        if code == 0 {
            if length != 0 || cursor != options.len() {
                return Err(CaptureFileError::Malformed("invalid end-of-options marker"));
            }
            return Ok(());
        }
        cursor += (length + 3) & !3;
        if cursor > options.len() {
            return Err(CaptureFileError::Malformed("invalid option length"));
        }
    }
    Ok(())
}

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

fn read_optional_exact<const N: usize>(
    reader: &mut impl Read,
) -> Result<Option<[u8; N]>, CaptureFileError> {
    let mut buffer = [0_u8; N];
    let mut read = 0;
    while read < N {
        match reader.read(&mut buffer[read..]) {
            Ok(0) if read == 0 => return Ok(None),
            Ok(0) => return Err(CaptureFileError::Malformed("truncated record header")),
            Ok(count) => read += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(Some(buffer))
}
fn u16_at(bytes: &[u8], endian: Endian) -> u16 {
    let value = [bytes[0], bytes[1]];
    match endian {
        Endian::Little => u16::from_le_bytes(value),
        Endian::Big => u16::from_be_bytes(value),
    }
}
fn u32_at(bytes: &[u8], endian: Endian) -> u32 {
    let value = [bytes[0], bytes[1], bytes[2], bytes[3]];
    match endian {
        Endian::Little => u32::from_le_bytes(value),
        Endian::Big => u32::from_be_bytes(value),
    }
}
fn verify_trailer(total_len: usize, body: &[u8], endian: Endian) -> Result<(), CaptureFileError> {
    if body.len() < 4
        || usize::try_from(u32_at(&body[body.len() - 4..], endian)).ok() != Some(total_len)
    {
        return Err(CaptureFileError::Malformed(
            "pcapng block length trailer mismatch",
        ));
    }
    Ok(())
}
fn map_header_error(error: io::Error) -> CaptureFileError {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        CaptureFileError::TruncatedHeader
    } else {
        error.into()
    }
}
fn truncated(error: io::Error, message: &'static str) -> CaptureFileError {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        CaptureFileError::Malformed(message)
    } else {
        error.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexray_core::{EndpointSummary, PacketId, PacketParseStatus, PacketSummary, ProtocolId};
    use std::sync::Arc;
    fn record() -> PacketRecord {
        PacketRecord {
            id: PacketId(1),
            source_interface: Some(SessionInterfaceId(0)),
            source_timestamp_resolution: Some(TimestampResolution::NANOSECONDS),
            pcapng: None,
            timestamp: CaptureTimestamp {
                unix_nanos: 1_500_000_123,
            },
            original_len: 4,
            captured_len: 4,
            bytes: Bytes::from_static(&[1, 2, 3, 4]),
            summary: PacketSummary {
                protocol: ProtocolId::Ethernet,
                source: EndpointSummary::default(),
                destination: EndpointSummary::default(),
                info: Arc::from("test"),
                vlan_id: None,
                ip_protocol: None,
                src_port: None,
                dst_port: None,
                tcp_flags: None,
                tcp_sequence: None,
                tcp_acknowledgment: None,
            },
            parse_status: PacketParseStatus::Parsed,
        }
    }

    fn push_u16(data: &mut Vec<u8>, value: u16, endian: Endian) {
        let bytes = match endian {
            Endian::Little => value.to_le_bytes(),
            Endian::Big => value.to_be_bytes(),
        };
        data.extend_from_slice(&bytes);
    }

    fn push_u32(data: &mut Vec<u8>, value: u32, endian: Endian) {
        let bytes = match endian {
            Endian::Little => value.to_le_bytes(),
            Endian::Big => value.to_be_bytes(),
        };
        data.extend_from_slice(&bytes);
    }

    fn pcapng_section(endian: Endian, resolutions: &[u8], packets: &[(u32, u64)]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&0x0a0d0d0a_u32.to_le_bytes());
        push_u32(&mut data, 28, endian);
        push_u32(&mut data, 0x1a2b3c4d, endian);
        push_u16(&mut data, 1, endian);
        push_u16(&mut data, 0, endian);
        let section_length = match endian {
            Endian::Little => u64::MAX.to_le_bytes(),
            Endian::Big => u64::MAX.to_be_bytes(),
        };
        data.extend_from_slice(&section_length);
        push_u32(&mut data, 28, endian);
        for resolution in resolutions {
            push_u32(&mut data, 1, endian);
            push_u32(&mut data, 32, endian);
            push_u16(&mut data, 1, endian);
            push_u16(&mut data, 0, endian);
            push_u32(&mut data, 262_144, endian);
            push_u16(&mut data, 9, endian);
            push_u16(&mut data, 1, endian);
            data.extend_from_slice(&[*resolution, 0, 0, 0]);
            push_u16(&mut data, 0, endian);
            push_u16(&mut data, 0, endian);
            push_u32(&mut data, 32, endian);
        }
        for (interface, timestamp) in packets {
            push_u32(&mut data, 6, endian);
            push_u32(&mut data, 36, endian);
            push_u32(&mut data, *interface, endian);
            push_u32(&mut data, (timestamp >> 32) as u32, endian);
            push_u32(&mut data, *timestamp as u32, endian);
            push_u32(&mut data, 1, endian);
            push_u32(&mut data, 1, endian);
            data.extend_from_slice(&[0xaa, 0, 0, 0]);
            push_u32(&mut data, 36, endian);
        }
        data
    }
    fn preserve_ingress(ingress: IngressPacket) -> PacketRecord {
        let mut packet = record();
        packet.source_interface = ingress.source_interface;
        packet.source_timestamp_resolution = ingress.source_timestamp_resolution;
        packet.pcapng = ingress.pcapng;
        packet.timestamp = ingress.timestamp;
        packet.original_len = ingress.original_len;
        packet.captured_len = ingress.bytes.len() as u32;
        packet.bytes = ingress.bytes;
        packet
    }

    #[test]
    fn external_wireshark_files_preserve_interfaces_options_and_timestamp() {
        for data in [
            include_bytes!("../tests/fixtures/wireshark-arp.pcapng").as_slice(),
            include_bytes!("../tests/fixtures/wireshark-multi.pcapng").as_slice(),
        ] {
            let original = CaptureReader::new(data)
                .expect("Wireshark file")
                .read_all(&CancellationToken::default())
                .expect("packets");
            assert!(!original.is_empty());
            for packet in &original {
                assert_eq!(packet.timestamp.unix_nanos, 1_577_836_801_500_000_000);
                assert!(
                    packet
                        .pcapng
                        .as_ref()
                        .expect("metadata")
                        .interface
                        .description
                        .windows(b"nexray-fixture".len())
                        .any(|value| value == b"nexray-fixture")
                );
            }
            let mut output = Vec::new();
            write_pcapng(
                &mut output,
                original.clone().into_iter().map(preserve_ingress),
            )
            .expect("write");
            let reopened = CaptureReader::new(output.as_slice())
                .expect("reopen")
                .read_all(&CancellationToken::default())
                .expect("read");
            assert_eq!(original.len(), reopened.len());
            let mut identities = HashMap::new();
            for (mut before, after) in original.into_iter().zip(reopened) {
                let mapped = identities
                    .entry(before.source_interface)
                    .or_insert(after.source_interface);
                assert_eq!(*mapped, after.source_interface);
                before.source_interface = after.source_interface;
                assert_eq!(before, after);
            }
            assert_eq!(
                identities
                    .values()
                    .collect::<std::collections::HashSet<_>>()
                    .len(),
                identities.len()
            );
        }
    }

    #[test]
    fn exact_subnanosecond_timestamp_and_opaque_options_round_trip_in_both_endians() {
        for endian in [Endian::Little, Endian::Big] {
            let mut data = pcapng_section(endian, &[12], &[(0, 1_500_000_123_456)]);
            // Append an opaque, endian-sensitive EPB option before the trailer.
            let mut option = Vec::new();
            push_u16(&mut option, 2988, endian);
            push_u16(&mut option, 4, endian);
            option.extend_from_slice(&[1, 2, 3, 4]);
            data.splice(92..92, option);
            let length = match endian {
                Endian::Little => 44_u32.to_le_bytes(),
                Endian::Big => 44_u32.to_be_bytes(),
            };
            data[64..68].copy_from_slice(&length);
            data[100..104].copy_from_slice(&length);
            let original = CaptureReader::new(data.as_slice())
                .expect("reader")
                .next_packet()
                .expect("read")
                .expect("packet");
            let mut output = Vec::new();
            write_pcapng(&mut output, [preserve_ingress(original.clone())]).expect("write");
            let reopened = CaptureReader::new(output.as_slice())
                .expect("reader")
                .next_packet()
                .expect("read")
                .expect("packet");
            assert_eq!(original, reopened);
        }
    }

    #[test]
    fn reads_external_tcpdump_fixture() {
        let data = include_bytes!("../tests/fixtures/tcpdump-arp.pcap");
        let mut reader = CaptureReader::new(data.as_slice()).expect("external fixture");
        let packet = reader.next_packet().expect("read").expect("ARP packet");
        assert_eq!(packet.timestamp.unix_nanos, 1_500_000_000);
        assert_eq!(packet.original_len, 42);
        assert_eq!(packet.bytes.len(), 42);
        assert_eq!(&packet.bytes[12..14], &[8, 6]);
        assert_eq!(&packet.bytes[28..32], &[192, 0, 2, 1]);
        assert_eq!(&packet.bytes[38..42], &[192, 0, 2, 2]);
        assert!(reader.next_packet().expect("EOF").is_none());
    }

    #[test]
    fn cancellation_is_checked_before_scanning_non_packet_blocks() {
        let data = pcapng_section(Endian::Little, &[], &[]);
        let mut reader = CaptureReader::new(data.as_slice()).expect("reader");
        let cancellation = CancellationToken::default();
        cancellation.cancel();
        assert!(matches!(
            reader.next_packet_cancellable(&cancellation),
            Err(CaptureFileError::Cancelled)
        ));
    }

    #[test]
    fn invalid_output_lengths_preserve_destination_in_both_formats() {
        for format in [CaptureFileFormat::Pcap, CaptureFileFormat::PcapNg] {
            let directory = tempfile::tempdir().expect("directory");
            let path = directory.path().join("capture");
            fs::write(&path, b"original").expect("fixture");
            let mut packet = record();
            packet.captured_len += 1;
            assert!(save_atomic(&path, format, [packet]).is_err());
            assert_eq!(fs::read(path).expect("read"), b"original");
        }
    }

    #[test]
    fn cancellation_after_last_packet_and_before_empty_save_preserves_destination() {
        for format in [CaptureFileFormat::Pcap, CaptureFileFormat::PcapNg] {
            let directory = tempfile::tempdir().expect("directory");
            let path = directory.path().join("capture");
            fs::write(&path, b"original").expect("fixture");
            let cancellation = CancellationToken::default();
            let result =
                save_atomic_cancellable(&path, format.clone(), [record()], &cancellation, |_| {
                    cancellation.cancel()
                });
            assert!(matches!(result, Err(CaptureFileError::Cancelled)));
            assert!(matches!(
                save_atomic_cancellable(&path, format, [], &cancellation, |_| {}),
                Err(CaptureFileError::Cancelled)
            ));
            assert_eq!(fs::read(path).expect("read"), b"original");
        }
    }

    #[test]
    fn validates_versions_and_lengths_at_every_section_boundary() {
        let mut data = pcapng_section(Endian::Little, &[6], &[(0, 1)]);
        data[14..16].copy_from_slice(&2_u16.to_le_bytes());
        for length in [-4_i64, -1, 0, 64, 68, 69, 72] {
            data[16..24].copy_from_slice(&length.to_le_bytes());
            for mut input in [Vec::new(), pcapng_section(Endian::Big, &[], &[])] {
                input.extend_from_slice(&data);
                let result = CaptureReader::new(input.as_slice())
                    .and_then(|reader| reader.read_all(&CancellationToken::default()));
                assert_eq!(result.is_ok(), matches!(length, -1 | 68), "length {length}");
            }
        }
        let mut second = pcapng_section(Endian::Big, &[], &[]);
        second[14..16].copy_from_slice(&1_u16.to_be_bytes());
        let mut input = pcapng_section(Endian::Little, &[], &[]);
        input.extend_from_slice(&second);
        assert!(matches!(
            CaptureReader::new(input.as_slice())
                .expect("header")
                .next_packet(),
            Err(CaptureFileError::Unsupported)
        ));
    }

    #[test]
    fn duplicate_timestamp_metadata_is_ambiguous() {
        let mut input = pcapng_section(Endian::Little, &[6], &[(0, 1)]);
        input.splice(52..52, [9, 0, 1, 0, 9, 0, 0, 0]);
        input[32..36].copy_from_slice(&40_u32.to_le_bytes());
        input[64..68].copy_from_slice(&40_u32.to_le_bytes());
        assert!(matches!(
            CaptureReader::new(input.as_slice())
                .expect("header")
                .next_packet(),
            Err(CaptureFileError::Malformed(
                "duplicate timestamp resolution"
            ))
        ));
    }

    #[test]
    fn rejects_unsupported_sections_and_packet_blocks() {
        let mut data = pcapng_section(Endian::Little, &[], &[]);
        data[12..14].copy_from_slice(&2_u16.to_le_bytes());
        assert!(matches!(
            CaptureReader::new(data.as_slice()),
            Err(CaptureFileError::Unsupported)
        ));
        for block in [2, 3] {
            let mut data = pcapng_section(Endian::Little, &[9], &[]);
            push_u32(&mut data, block, Endian::Little);
            push_u32(&mut data, 12, Endian::Little);
            push_u32(&mut data, 12, Endian::Little);
            assert!(matches!(
                CaptureReader::new(data.as_slice())
                    .expect("reader")
                    .next_packet(),
                Err(CaptureFileError::Unsupported)
            ));
        }
    }

    #[test]
    fn pcapng_timestamp_offset_is_applied_in_both_byte_orders() {
        for endian in [Endian::Little, Endian::Big] {
            let mut data = pcapng_section(endian, &[6], &[(0, 2_000_000)]);
            let mut option = Vec::new();
            push_u16(&mut option, 14, endian);
            push_u16(&mut option, 8, endian);
            option.extend_from_slice(&match endian {
                Endian::Little => (-1_i64).to_le_bytes(),
                Endian::Big => (-1_i64).to_be_bytes(),
            });
            data.splice(52..52, option);
            let length = match endian {
                Endian::Little => 44_u32.to_le_bytes(),
                Endian::Big => 44_u32.to_be_bytes(),
            };
            data[32..36].copy_from_slice(&length);
            data[68..72].copy_from_slice(&length);
            let packet = CaptureReader::new(data.as_slice())
                .expect("reader")
                .next_packet()
                .expect("read")
                .expect("packet");
            assert_eq!(packet.timestamp.unix_nanos, 1_000_000_000);
        }
    }

    #[test]
    fn pcap_round_trip_preserves_bytes_and_timestamp() {
        let mut data = Vec::new();
        write_pcap(&mut data, [record()]).expect("write");
        let mut reader = CaptureReader::new(data.as_slice()).expect("reader");
        let packet = reader.next_packet().expect("read").expect("packet");
        assert_eq!(packet.bytes.as_ref(), &[1, 2, 3, 4]);
        assert_eq!(packet.timestamp.unix_nanos, 1_500_000_123);
    }
    #[test]
    fn pcapng_round_trip_preserves_bytes_and_timestamp() {
        let mut data = Vec::new();
        write_pcapng(&mut data, [record()]).expect("write");
        let mut reader = CaptureReader::new(data.as_slice()).expect("reader");
        let packet = reader.next_packet().expect("read").expect("packet");
        assert_eq!(packet.bytes.as_ref(), &[1, 2, 3, 4]);
        assert_eq!(packet.timestamp.unix_nanos, 1_500_000_123);
    }
    #[test]
    fn rejects_oversized_pcap_record_before_allocation() {
        let mut data = vec![0x4d, 0x3c, 0xb2, 0xa1];
        data.extend_from_slice(&2_u16.to_le_bytes());
        data.extend_from_slice(&4_u16.to_le_bytes());
        data.extend_from_slice(&[0; 8]);
        data.extend_from_slice(&u32::MAX.to_le_bytes());
        data.extend_from_slice(&1_u32.to_le_bytes());
        data.extend_from_slice(&[0; 8]);
        data.extend_from_slice(&(MAX_CAPTURED_PACKET as u32 + 1).to_le_bytes());
        data.extend_from_slice(&(MAX_CAPTURED_PACKET as u32 + 1).to_le_bytes());
        let mut reader = CaptureReader::new(data.as_slice()).expect("reader");
        assert!(reader.next_packet().is_err());
    }

    #[test]
    fn atomic_save_replaces_existing_capture_and_reports_progress() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory
            .path()
            .join("capture \u{30cd}\u{30c3}\u{30c8}.pcapng");
        fs::write(&path, b"old content").expect("fixture");
        let cancellation = CancellationToken::default();
        let mut observed = Vec::new();
        save_atomic_cancellable(
            &path,
            CaptureFileFormat::PcapNg,
            [record(), record()],
            &cancellation,
            |progress| observed.push(progress),
        )
        .expect("replace");
        assert_eq!(observed.last().expect("progress").packets_written, 2);
        let mut reader = CaptureReader::new(fs::File::open(path).expect("open")).expect("reader");
        assert!(reader.next_packet().expect("first").is_some());
        assert!(reader.next_packet().expect("second").is_some());
        assert!(reader.next_packet().expect("end").is_none());
    }

    #[cfg(windows)]
    #[test]
    fn sharing_violation_preserves_destination_and_cleans_temporary_file() {
        use std::os::windows::fs::OpenOptionsExt as _;
        let directory = tempfile::tempdir().expect("directory");
        let path = directory.path().join("locked capture.pcapng");
        fs::write(&path, b"original").expect("fixture");
        let reader = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&path)
            .expect("reader");
        assert!(save_atomic(&path, CaptureFileFormat::PcapNg, [record()]).is_err());
        assert_eq!(fs::read(&path).expect("preserved"), b"original");
        assert_eq!(fs::read_dir(directory.path()).expect("entries").count(), 1);
        drop(reader);
        save_atomic(&path, CaptureFileFormat::PcapNg, [record()])
            .expect("retry after closing reader");
    }

    #[test]
    fn cancelled_atomic_save_preserves_existing_destination() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("capture.pcapng");
        fs::write(&path, b"existing capture").expect("fixture");
        let cancellation = CancellationToken::default();
        cancellation.cancel();
        let error = save_atomic_cancellable(
            &path,
            CaptureFileFormat::PcapNg,
            [record()],
            &cancellation,
            |_| {},
        )
        .expect_err("cancelled");
        assert!(matches!(error, CaptureFileError::Cancelled));
        assert_eq!(fs::read(path).expect("preserved"), b"existing capture");
    }

    #[test]
    fn streaming_pcapng_writer_publishes_complete_packets_after_flush() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("recovery.pcapng");
        let file = fs::File::create(&path).expect("create");
        let mut writer = PcapNgStreamWriter::new(file).expect("writer");
        writer.write_packet(&record()).expect("packet");
        writer.flush().expect("flush");
        let mut reader = CaptureReader::new(fs::File::open(path).expect("open")).expect("reader");
        assert!(reader.next_packet().expect("packet").is_some());
        assert!(reader.next_packet().expect("end").is_none());
    }

    #[test]
    fn pcapng_reader_accepts_multiple_sections() {
        let directory = tempfile::tempdir().expect("tempdir");
        let first = directory.path().join("first.pcapng");
        let second = directory.path().join("second.pcapng");
        save_atomic(&first, CaptureFileFormat::PcapNg, [record()]).expect("first section");
        save_atomic(&second, CaptureFileFormat::PcapNg, [record()]).expect("second section");
        let mut combined = fs::read(first).expect("read first section");
        combined.extend_from_slice(&fs::read(second).expect("read second section"));

        let mut reader = CaptureReader::new(combined.as_slice()).expect("reader");
        assert!(reader.next_packet().expect("first packet").is_some());
        assert!(reader.next_packet().expect("second packet").is_some());
        assert!(reader.next_packet().expect("end").is_none());
    }

    #[test]
    fn pcapng_mixed_endian_sections_preserve_unique_interfaces_and_resolutions() {
        let mut data = pcapng_section(Endian::Little, &[6], &[(0, 1_500_000)]);
        data.extend_from_slice(&pcapng_section(
            Endian::Big,
            &[6, 9],
            &[(0, 2_000_000), (1, 3_000_000_123)],
        ));
        let mut reader = CaptureReader::new(data.as_slice()).expect("reader");
        let packets = [
            reader.next_packet().expect("first").expect("packet"),
            reader.next_packet().expect("second").expect("packet"),
            reader.next_packet().expect("third").expect("packet"),
        ];
        assert_eq!(
            packets.each_ref().map(|packet| packet.source_interface),
            [
                Some(SessionInterfaceId(0)),
                Some(SessionInterfaceId(1)),
                Some(SessionInterfaceId(2)),
            ]
        );
        assert_eq!(
            packets
                .each_ref()
                .map(|packet| packet.source_timestamp_resolution),
            [
                Some(TimestampResolution::MICROSECONDS),
                Some(TimestampResolution::MICROSECONDS),
                Some(TimestampResolution::NANOSECONDS),
            ]
        );
        assert_eq!(
            packets.each_ref().map(|packet| packet.timestamp.unix_nanos),
            [1_500_000_000, 2_000_000_000, 3_000_000_123]
        );
        assert!(reader.next_packet().expect("end").is_none());
    }

    #[test]
    fn pcapng_round_trip_preserves_multi_interface_resolution_metadata() {
        let mut nanosecond = record();
        nanosecond.source_interface = Some(SessionInterfaceId(0));
        nanosecond.source_timestamp_resolution = Some(TimestampResolution::NANOSECONDS);
        let mut microsecond = record();
        microsecond.id = PacketId(2);
        microsecond.source_interface = Some(SessionInterfaceId(1));
        microsecond.source_timestamp_resolution = Some(TimestampResolution::MICROSECONDS);
        microsecond.timestamp.unix_nanos = 2_500_123_000;

        let mut data = Vec::new();
        write_pcapng(&mut data, [nanosecond, microsecond]).expect("write");
        let mut reader = CaptureReader::new(data.as_slice()).expect("reader");
        let first = reader.next_packet().expect("first").expect("packet");
        let second = reader.next_packet().expect("second").expect("packet");
        assert_eq!(first.source_interface, Some(SessionInterfaceId(0)));
        assert_eq!(second.source_interface, Some(SessionInterfaceId(1)));
        assert_eq!(
            first.source_timestamp_resolution,
            Some(TimestampResolution::NANOSECONDS)
        );
        assert_eq!(
            second.source_timestamp_resolution,
            Some(TimestampResolution::MICROSECONDS)
        );
        assert_eq!(first.timestamp.unix_nanos, 1_500_000_123);
        assert_eq!(second.timestamp.unix_nanos, 2_500_123_000);
    }

    #[test]
    fn rejects_oversized_pcapng_block_before_allocation() {
        let mut data = pcapng_section(Endian::Little, &[], &[]);
        push_u32(&mut data, 6, Endian::Little);
        push_u32(
            &mut data,
            u32::try_from(MAX_BLOCK_SIZE + 4).expect("test block size"),
            Endian::Little,
        );
        let mut reader = CaptureReader::new(data.as_slice()).expect("reader");
        assert!(matches!(
            reader.next_packet(),
            Err(CaptureFileError::Malformed("invalid pcapng block length"))
        ));
    }
}
