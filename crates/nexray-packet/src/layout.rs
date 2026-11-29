//! Shared, capture- and wire-length-bounded layer discovery.

/// Validated offsets into the original Ethernet frame. Transport fields are
/// absent on non-initial fragments. Jumbograms are not supported.
#[derive(Clone, Copy, Debug)]
pub struct PacketLayout {
    pub ethertype: u16,
    pub network_offset: usize,
    pub ip_protocol: Option<u8>,
    pub transport_offset: usize,
    pub network_end: usize,
    pub udp_payload_offset: Option<usize>,
    pub payload_end: usize,
}

/// Discovers up to two VLAN tags and bounds every subsequent read to IP/UDP
/// lengths as well as the captured bytes, excluding Ethernet padding.
pub fn packet_layout(bytes: &[u8]) -> Option<PacketLayout> {
    let mut ethertype = word(bytes, 12)?;
    let mut offset = 14;
    for _ in 0..2 {
        if !matches!(ethertype, 0x8100 | 0x88a8 | 0x9100) {
            break;
        }
        ethertype = word(bytes, offset + 2)?;
        offset += 4;
    }
    network_layout(bytes, offset, ethertype)
}

pub(crate) fn network_layout(bytes: &[u8], offset: usize, ethertype: u16) -> Option<PacketLayout> {
    let (mut protocol, mut transport, end) = match ethertype {
        0x0800 => {
            let header = bytes.get(offset..offset.checked_add(20)?)?;
            let length = usize::from(header[0] & 15) * 4;
            let total = usize::from(word(header, 2)?);
            if header[0] >> 4 != 4 || length < 20 || total < length {
                return None;
            }
            bytes.get(offset..offset.checked_add(length)?)?;
            let protocol = (word(header, 6)? & 0x1fff == 0).then_some(header[9]);
            (
                protocol,
                offset + length,
                bytes.len().min(offset.checked_add(total)?),
            )
        }
        0x86dd => {
            let header = bytes.get(offset..offset.checked_add(40)?)?;
            if header[0] >> 4 != 6 {
                return None;
            }
            let total = 40 + usize::from(word(header, 4)?);
            (
                Some(header[6]),
                offset + 40,
                bytes.len().min(offset.checked_add(total)?),
            )
        }
        _ => (None, offset, bytes.len()),
    };
    let bounded = bytes.get(..end)?;
    if ethertype == 0x86dd {
        // Every extension consumes at least eight bytes; the wire length bounds
        // traversal without an attacker-controlled recursion depth.
        while let Some(kind @ (0 | 43 | 44 | 51 | 60)) = protocol {
            let header = bounded.get(transport..transport.checked_add(2)?)?;
            let length = match kind {
                44 => 8,
                51 => (usize::from(header[1]) + 2) * 4,
                _ => (usize::from(header[1]) + 1) * 8,
            };
            let extension = bounded.get(transport..transport.checked_add(length)?)?;
            protocol = Some(header[0]);
            transport += length;
            if kind == 44 && word(extension, 2)? & 0xfff8 != 0 {
                protocol = None;
                break;
            }
        }
    }
    let mut payload_end = end;
    let udp_payload_offset = if protocol == Some(17) {
        bounded
            .get(transport..transport.checked_add(8)?)
            .and_then(|header| {
                let length = usize::from(word(header, 4)?);
                if length < 8 {
                    return None;
                }
                payload_end = end.min(transport.checked_add(length)?);
                Some(transport + 8)
            })
    } else {
        None
    };
    Some(PacketLayout {
        ethertype,
        network_offset: offset,
        ip_protocol: protocol,
        transport_offset: transport,
        network_end: end,
        udp_payload_offset,
        payload_end,
    })
}

fn word(bytes: &[u8], offset: usize) -> Option<u16> {
    let bytes = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4() -> Vec<u8> {
        let mut frame = vec![0; 80];
        frame[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
        frame[14] = 0x45;
        frame[16..18].copy_from_slice(&32_u16.to_be_bytes());
        frame[23] = 17;
        frame[38..40].copy_from_slice(&12_u16.to_be_bytes());
        frame
    }

    #[test]
    fn wire_lengths_exclude_padding_and_reject_malformed_headers() {
        let mut frame = ipv4();
        let layout = packet_layout(&frame).expect("IPv4 UDP");
        assert_eq!(layout.udp_payload_offset, Some(42));
        assert_eq!(layout.payload_end, 46);
        frame[38..40].copy_from_slice(&8_u16.to_be_bytes());
        assert_eq!(packet_layout(&frame).expect("UDP").payload_end, 42);
        frame[38..40].copy_from_slice(&7_u16.to_be_bytes());
        assert!(
            packet_layout(&frame)
                .expect("IP")
                .udp_payload_offset
                .is_none()
        );
        frame[16..18].copy_from_slice(&19_u16.to_be_bytes());
        assert!(packet_layout(&frame).is_none());
        frame = ipv4();
        frame[14] = 0x4f;
        assert!(packet_layout(&frame).is_none());
    }

    #[test]
    fn non_initial_ipv4_fragments_do_not_expose_transport_fields() {
        let mut frame = ipv4();
        frame[20..22].copy_from_slice(&1_u16.to_be_bytes());
        let layout = packet_layout(&frame).expect("fragment");
        assert!(layout.ip_protocol.is_none());
        assert!(layout.udp_payload_offset.is_none());
    }

    #[test]
    fn ipv6_extensions_and_fragments_are_bounded_by_payload_length() {
        for kind in [0, 43, 44, 51, 60] {
            let mut frame = vec![0; 90];
            frame[12..14].copy_from_slice(&0x86dd_u16.to_be_bytes());
            frame[14] = 0x60;
            frame[18..20].copy_from_slice(&20_u16.to_be_bytes());
            frame[20] = kind;
            frame[54] = 17;
            frame[66..68].copy_from_slice(&12_u16.to_be_bytes());
            let layout = packet_layout(&frame).expect("extension");
            assert_eq!(layout.udp_payload_offset, Some(70));
            assert_eq!(layout.payload_end, 74);
            if kind == 44 {
                frame[56..58].copy_from_slice(&8_u16.to_be_bytes());
                assert!(
                    packet_layout(&frame)
                        .expect("fragment")
                        .ip_protocol
                        .is_none()
                );
            }
            frame[18..20].copy_from_slice(&7_u16.to_be_bytes());
            assert!(packet_layout(&frame).is_none());
        }
    }

    #[test]
    fn every_truncated_prefix_is_safe() {
        let frame = ipv4();
        for end in 0..frame.len() {
            if let Some(layout) = packet_layout(&frame[..end]) {
                assert!(layout.network_end <= end);
                assert!(layout.payload_end <= end);
            }
        }
    }
}
