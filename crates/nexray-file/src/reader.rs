use bytes::Bytes;
use nexray_core::{
    CancellationToken, CaptureFileFormat, CaptureTimestamp, IngressPacket, PcapNgPacketMetadata,
    SessionInterfaceId, TimestampResolution,
};
use std::io::{self, BufReader, Read};
use std::sync::Arc;

use super::pcapng::{PcapNgState, parse_interface_description, u16_at, u32_at, validate_options};
use super::{CaptureFileError, Endian, MAX_BLOCK_SIZE, MAX_CAPTURED_PACKET};

#[derive(Debug)]
struct PcapState {
    endian: Endian,
    nanos: bool,
    snaplen: u32,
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
