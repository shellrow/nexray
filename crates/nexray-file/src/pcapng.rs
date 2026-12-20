use super::{
    CaptureFileError, Endian, MAX_INTERFACES, MAX_METADATA_BYTES, MAX_SECTION_METADATA_BYTES,
};
use bytes::Bytes;
use nexray_core::{PcapNgInterfaceMetadata, SessionInterfaceId};
use std::sync::Arc;

#[derive(Clone, Debug)]
pub(super) struct InterfaceInfo {
    pub(super) session_id: SessionInterfaceId,
    pub(super) timestamp_denominator: u64,
    pub(super) timestamp_offset_seconds: i64,
    pub(super) snaplen: u32,
    pub(super) metadata: Arc<PcapNgInterfaceMetadata>,
}

#[derive(Debug)]
pub(super) struct PcapNgState {
    pub(super) remaining_section_bytes: Option<u64>,
    pub(super) endian: Endian,
    pub(super) interfaces: Vec<InterfaceInfo>,
    pub(super) next_session_interface_id: u64,
    pub(super) metadata_bytes: usize,
}

pub(super) fn parse_interface_description(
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

pub(super) fn validate_options(options: &[u8], endian: Endian) -> Result<(), CaptureFileError> {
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

pub(super) fn u16_at(bytes: &[u8], endian: Endian) -> u16 {
    let value = [bytes[0], bytes[1]];
    match endian {
        Endian::Little => u16::from_le_bytes(value),
        Endian::Big => u16::from_be_bytes(value),
    }
}
pub(super) fn u32_at(bytes: &[u8], endian: Endian) -> u32 {
    let value = [bytes[0], bytes[1], bytes[2], bytes[3]];
    match endian {
        Endian::Little => u32::from_le_bytes(value),
        Endian::Big => u32::from_be_bytes(value),
    }
}
