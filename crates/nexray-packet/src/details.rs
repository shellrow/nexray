use super::verify_checksums;
use std::cell::Cell;
use std::sync::Arc;

use crate::layout;
use nexray_core::{
    ByteRange, DetailNodeId, DetailSeverity, PacketDetailNode, PacketParseStatus, PacketRecord,
};

use super::summary::arp_has_ethernet_ipv4_addresses;

/// Protocol detail decoders are independent from the UI and return validated byte ranges.
pub trait ProtocolDetailDecoder {
    fn decode(&self, record: &PacketRecord) -> Arc<[PacketDetailNode]>;
}

/// Built-in Ethernet, IP, transport, and application-protocol detail decoder.
#[derive(Clone, Copy, Debug, Default)]
pub struct BuiltinProtocolDetailDecoder;

impl ProtocolDetailDecoder for BuiltinProtocolDetailDecoder {
    fn decode(&self, record: &PacketRecord) -> Arc<[PacketDetailNode]> {
        decode_builtin_details(record)
    }
}

/// Builds a protocol detail tree with byte ranges into the original frame.
pub fn decode_details(record: &PacketRecord) -> Arc<[PacketDetailNode]> {
    BuiltinProtocolDetailDecoder.decode(record)
}

fn decode_builtin_details(record: &PacketRecord) -> Arc<[PacketDetailNode]> {
    let bytes = &record.bytes;
    let next_id = Cell::new(1_u64);
    let mut nodes = Vec::new();
    nodes.push(node(
        &next_id,
        format!("Frame {}", record.id.0),
        Some(format!("{} bytes captured", bytes.len())),
        Some(ByteRange {
            offset: 0,
            length: bytes.len(),
        }),
        Vec::new(),
    ));
    if bytes.len() >= 14 {
        let children = vec![
            node(
                &next_id,
                "Destination",
                Some(format_mac(&bytes[0..6])),
                Some(ByteRange {
                    offset: 0,
                    length: 6,
                }),
                Vec::new(),
            ),
            node(
                &next_id,
                "Source",
                Some(format_mac(&bytes[6..12])),
                Some(ByteRange {
                    offset: 6,
                    length: 6,
                }),
                Vec::new(),
            ),
            node(
                &next_id,
                "EtherType",
                Some(format!(
                    "0x{:04x}",
                    u16::from_be_bytes([bytes[12], bytes[13]])
                )),
                Some(ByteRange {
                    offset: 12,
                    length: 2,
                }),
                Vec::new(),
            ),
        ];
        nodes.push(node(
            &next_id,
            "Ethernet II",
            None::<Arc<str>>,
            Some(ByteRange {
                offset: 0,
                length: 14,
            }),
            children,
        ));
        append_network_details(bytes, &next_id, &mut nodes);
        let checksum_children = verify_checksums(record)
            .into_iter()
            .map(|verification| {
                node(
                    &next_id,
                    verification.protocol,
                    Some(verification.status.label()),
                    Some(verification.byte_range),
                    Vec::new(),
                )
            })
            .collect::<Vec<_>>();
        if !checksum_children.is_empty() {
            nodes.push(node(
                &next_id,
                "Checksum validation",
                Some("Calculated from captured bytes"),
                None,
                checksum_children,
            ));
        }
    }
    let severity = match record.parse_status {
        PacketParseStatus::Malformed(_) | PacketParseStatus::Truncated(_) => {
            DetailSeverity::Warning
        }
        _ => DetailSeverity::Normal,
    };
    if severity != DetailSeverity::Normal {
        let message = match &record.parse_status {
            PacketParseStatus::Malformed(issue) | PacketParseStatus::Truncated(issue) => {
                issue.message.clone()
            }
            _ => Arc::from("Parse issue"),
        };
        let issue_id = next_id.get();
        next_id.set(issue_id.saturating_add(1));
        nodes.push(PacketDetailNode {
            id: DetailNodeId(issue_id),
            label: Arc::from("Parse issue"),
            value: Some(message),
            byte_range: None,
            children: Arc::from([]),
            severity,
        });
    }
    Arc::from(nodes)
}

fn append_network_details(bytes: &[u8], next_id: &Cell<u64>, nodes: &mut Vec<PacketDetailNode>) {
    if bytes.len() < 14 {
        return;
    }
    let mut offset = 14_usize;
    let mut ethertype = u16::from_be_bytes([bytes[12], bytes[13]]);
    for _ in 0..2 {
        if !matches!(ethertype, 0x8100 | 0x88a8 | 0x9100) || bytes.len() < offset + 4 {
            break;
        }
        let control = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
        let inner = u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]);
        nodes.push(node(
            next_id,
            "802.1Q Virtual LAN",
            Some(format!("VLAN {}", control & 0x0fff)),
            bounded_range(bytes, offset, 4),
            vec![
                node(
                    next_id,
                    "Priority",
                    Some(((control >> 13) & 0x7).to_string()),
                    bounded_range(bytes, offset, 2),
                    Vec::new(),
                ),
                node(
                    next_id,
                    "VLAN ID",
                    Some((control & 0x0fff).to_string()),
                    bounded_range(bytes, offset, 2),
                    Vec::new(),
                ),
                node(
                    next_id,
                    "Inner EtherType",
                    Some(format!("0x{inner:04x}")),
                    bounded_range(bytes, offset + 2, 2),
                    Vec::new(),
                ),
            ],
        ));
        ethertype = inner;
        offset += 4;
    }
    match ethertype {
        0x0806 => append_arp_details(bytes, offset, next_id, nodes),
        0x0800 => append_ipv4_details(bytes, offset, next_id, nodes),
        0x86dd => append_ipv6_details(bytes, offset, next_id, nodes),
        _ => {}
    }
}

fn append_arp_details(
    bytes: &[u8],
    offset: usize,
    next_id: &Cell<u64>,
    nodes: &mut Vec<PacketDetailNode>,
) {
    if bytes.len() < offset + 28 || !arp_has_ethernet_ipv4_addresses(&bytes[offset..]) {
        return;
    }
    let operation = u16::from_be_bytes([bytes[offset + 6], bytes[offset + 7]]);
    nodes.push(node(
        next_id,
        "Address Resolution Protocol",
        Some(format!("Opcode {operation}")),
        bounded_range(bytes, offset, 28),
        vec![
            node(
                next_id,
                "Opcode",
                Some(operation.to_string()),
                bounded_range(bytes, offset + 6, 2),
                Vec::new(),
            ),
            node(
                next_id,
                "Sender MAC",
                Some(format_mac(&bytes[offset + 8..offset + 14])),
                bounded_range(bytes, offset + 8, 6),
                Vec::new(),
            ),
            node(
                next_id,
                "Sender IPv4",
                Some(format_ipv4(&bytes[offset + 14..offset + 18])),
                bounded_range(bytes, offset + 14, 4),
                Vec::new(),
            ),
            node(
                next_id,
                "Target MAC",
                Some(format_mac(&bytes[offset + 18..offset + 24])),
                bounded_range(bytes, offset + 18, 6),
                Vec::new(),
            ),
            node(
                next_id,
                "Target IPv4",
                Some(format_ipv4(&bytes[offset + 24..offset + 28])),
                bounded_range(bytes, offset + 24, 4),
                Vec::new(),
            ),
        ],
    ));
}

fn append_ipv4_details(
    bytes: &[u8],
    offset: usize,
    next_id: &Cell<u64>,
    nodes: &mut Vec<PacketDetailNode>,
) {
    if bytes.len() < offset + 20 {
        return;
    }
    let header_length = usize::from(bytes[offset] & 0x0f).saturating_mul(4);
    if header_length < 20 || bytes.len() < offset + header_length {
        return;
    }
    let protocol = bytes[offset + 9];
    nodes.push(node(
        next_id,
        "Internet Protocol Version 4",
        Some(format!(
            "{} → {}",
            format_ipv4(&bytes[offset + 12..offset + 16]),
            format_ipv4(&bytes[offset + 16..offset + 20])
        )),
        bounded_range(bytes, offset, header_length),
        vec![
            node(
                next_id,
                "Version and Header Length",
                Some(format!("IPv4, {header_length} bytes")),
                bounded_range(bytes, offset, 1),
                Vec::new(),
            ),
            node(
                next_id,
                "Total Length",
                Some(u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]).to_string()),
                bounded_range(bytes, offset + 2, 2),
                Vec::new(),
            ),
            node(
                next_id,
                "Time to Live",
                Some(bytes[offset + 8].to_string()),
                bounded_range(bytes, offset + 8, 1),
                Vec::new(),
            ),
            node(
                next_id,
                "Protocol",
                Some(protocol.to_string()),
                bounded_range(bytes, offset + 9, 1),
                Vec::new(),
            ),
            node(
                next_id,
                "Source",
                Some(format_ipv4(&bytes[offset + 12..offset + 16])),
                bounded_range(bytes, offset + 12, 4),
                Vec::new(),
            ),
            node(
                next_id,
                "Destination",
                Some(format_ipv4(&bytes[offset + 16..offset + 20])),
                bounded_range(bytes, offset + 16, 4),
                Vec::new(),
            ),
        ],
    ));
    append_network_transport_details(bytes, offset, 0x0800, next_id, nodes);
}

fn append_ipv6_details(
    bytes: &[u8],
    offset: usize,
    next_id: &Cell<u64>,
    nodes: &mut Vec<PacketDetailNode>,
) {
    if bytes.len() < offset + 40 {
        return;
    }
    let next_header = bytes[offset + 6];
    nodes.push(node(
        next_id,
        "Internet Protocol Version 6",
        Some(format!(
            "{} → {}",
            format_ipv6(&bytes[offset + 8..offset + 24]),
            format_ipv6(&bytes[offset + 24..offset + 40])
        )),
        bounded_range(bytes, offset, 40),
        vec![
            node(
                next_id,
                "Payload Length",
                Some(u16::from_be_bytes([bytes[offset + 4], bytes[offset + 5]]).to_string()),
                bounded_range(bytes, offset + 4, 2),
                Vec::new(),
            ),
            node(
                next_id,
                "Next Header",
                Some(next_header.to_string()),
                bounded_range(bytes, offset + 6, 1),
                Vec::new(),
            ),
            node(
                next_id,
                "Hop Limit",
                Some(bytes[offset + 7].to_string()),
                bounded_range(bytes, offset + 7, 1),
                Vec::new(),
            ),
            node(
                next_id,
                "Source",
                Some(format_ipv6(&bytes[offset + 8..offset + 24])),
                bounded_range(bytes, offset + 8, 16),
                Vec::new(),
            ),
            node(
                next_id,
                "Destination",
                Some(format_ipv6(&bytes[offset + 24..offset + 40])),
                bounded_range(bytes, offset + 24, 16),
                Vec::new(),
            ),
        ],
    ));
    append_network_transport_details(bytes, offset, 0x86dd, next_id, nodes);
}

fn append_network_transport_details(
    bytes: &[u8],
    offset: usize,
    ethertype: u16,
    next_id: &Cell<u64>,
    nodes: &mut Vec<PacketDetailNode>,
) {
    let Some(layout) = layout::network_layout(bytes, offset, ethertype) else {
        return;
    };
    let bytes = &bytes[..layout.network_end];
    if let Some(protocol) = layout.ip_protocol {
        append_transport_details(bytes, layout.transport_offset, protocol, next_id, nodes);
    } else {
        append_data_details(bytes, layout.transport_offset, next_id, nodes);
    }
}

fn append_transport_details(
    bytes: &[u8],
    offset: usize,
    protocol: u8,
    next_id: &Cell<u64>,
    nodes: &mut Vec<PacketDetailNode>,
) {
    match protocol {
        6 => append_tcp_details(bytes, offset, next_id, nodes),
        17 => append_udp_details(bytes, offset, next_id, nodes),
        1 | 58 => append_icmp_details(bytes, offset, protocol == 58, next_id, nodes),
        47 => append_gre_details(bytes, offset, next_id, nodes),
        _ => {}
    }
}

fn append_tcp_details(
    bytes: &[u8],
    offset: usize,
    next_id: &Cell<u64>,
    nodes: &mut Vec<PacketDetailNode>,
) {
    if bytes.len() < offset + 20 {
        return;
    }
    let header_length = usize::from(bytes[offset + 12] >> 4) * 4;
    if header_length < 20 {
        return;
    }
    let length = header_length.min(bytes.len() - offset);
    nodes.push(node(
        next_id,
        "Transmission Control Protocol",
        Some(format!(
            "{} → {}",
            u16::from_be_bytes([bytes[offset], bytes[offset + 1]]),
            u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]])
        )),
        bounded_range(bytes, offset, length),
        vec![
            integer_node(next_id, "Source Port", bytes, offset, 2),
            integer_node(next_id, "Destination Port", bytes, offset + 2, 2),
            integer_node(next_id, "Sequence Number", bytes, offset + 4, 4),
            integer_node(next_id, "Acknowledgment Number", bytes, offset + 8, 4),
            node(
                next_id,
                "Flags",
                Some(format!(
                    "0x{:03x}",
                    u16::from(bytes[offset + 13]) | (u16::from(bytes[offset + 12] & 1) << 8)
                )),
                bounded_range(bytes, offset + 12, 2),
                Vec::new(),
            ),
            integer_node(next_id, "Window", bytes, offset + 14, 2),
            integer_node(next_id, "Checksum", bytes, offset + 16, 2),
        ],
    ));
    append_payload_field(bytes, offset + header_length, "TCP Payload", next_id, nodes);
    append_data_details(bytes, offset + header_length, next_id, nodes);
}

fn append_udp_details(
    bytes: &[u8],
    offset: usize,
    next_id: &Cell<u64>,
    nodes: &mut Vec<PacketDetailNode>,
) {
    if bytes.len() < offset + 8 {
        return;
    }
    let source = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
    let destination = u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]);
    nodes.push(node(
        next_id,
        "User Datagram Protocol",
        Some(format!("{source} → {destination}")),
        bounded_range(bytes, offset, 8),
        vec![
            integer_node(next_id, "Source Port", bytes, offset, 2),
            integer_node(next_id, "Destination Port", bytes, offset + 2, 2),
            integer_node(next_id, "Length", bytes, offset + 4, 2),
            integer_node(next_id, "Checksum", bytes, offset + 6, 2),
        ],
    ));
    let length = usize::from(u16::from_be_bytes([bytes[offset + 4], bytes[offset + 5]]));
    if length < 8 {
        return;
    }
    let bytes = &bytes[..bytes.len().min(offset + length)];
    let payload = offset + 8;
    append_payload_field(bytes, payload, "UDP Payload", next_id, nodes);
    let decoded_layers = nodes.len();
    if source == 53 || destination == 53 {
        append_dns_details(bytes, payload, next_id, nodes);
    } else if matches!(source, 67 | 68) || matches!(destination, 67 | 68) {
        append_dhcp_details(bytes, payload, next_id, nodes);
    } else if source == 4789 || destination == 4789 {
        append_vxlan_details(bytes, payload, next_id, nodes);
    }
    if nodes.len() == decoded_layers {
        append_data_details(bytes, payload, next_id, nodes);
    }
}

/// Adds captured transport payload without changing the parent header range.
fn append_payload_field(
    bytes: &[u8],
    offset: usize,
    label: &str,
    next_id: &Cell<u64>,
    nodes: &mut [PacketDetailNode],
) {
    if offset >= bytes.len() {
        return;
    }
    if let Some(transport) = nodes.last_mut() {
        let mut children = transport.children.to_vec();
        children.push(node(
            next_id,
            label,
            Some(format!("{} bytes", bytes.len() - offset)),
            bounded_range(bytes, offset, bytes.len() - offset),
            Vec::new(),
        ));
        transport.children = children.into();
    }
}

fn append_data_details(
    bytes: &[u8],
    offset: usize,
    next_id: &Cell<u64>,
    nodes: &mut Vec<PacketDetailNode>,
) {
    if offset < bytes.len() {
        nodes.push(node(
            next_id,
            format!("Data ({} bytes)", bytes.len() - offset),
            None::<Arc<str>>,
            bounded_range(bytes, offset, bytes.len() - offset),
            Vec::new(),
        ));
    }
}

fn append_icmp_details(
    bytes: &[u8],
    offset: usize,
    ipv6: bool,
    next_id: &Cell<u64>,
    nodes: &mut Vec<PacketDetailNode>,
) {
    if bytes.len() < offset + 4 {
        return;
    }
    let icmp_type = bytes[offset];
    let ndp = ipv6 && matches!(icmp_type, 133..=137);
    nodes.push(node(
        next_id,
        if ndp {
            "IPv6 Neighbor Discovery"
        } else if ipv6 {
            "Internet Control Message Protocol v6"
        } else {
            "Internet Control Message Protocol"
        },
        Some(format!("Type {icmp_type}, Code {}", bytes[offset + 1])),
        bounded_range(bytes, offset, bytes.len() - offset),
        vec![
            node(
                next_id,
                "Type",
                Some(icmp_type.to_string()),
                bounded_range(bytes, offset, 1),
                Vec::new(),
            ),
            node(
                next_id,
                "Code",
                Some(bytes[offset + 1].to_string()),
                bounded_range(bytes, offset + 1, 1),
                Vec::new(),
            ),
            integer_node(next_id, "Checksum", bytes, offset + 2, 2),
        ],
    ));
}

pub(super) fn append_dns_details(
    bytes: &[u8],
    offset: usize,
    next_id: &Cell<u64>,
    nodes: &mut Vec<PacketDetailNode>,
) {
    if bytes.len() < offset + 12 {
        return;
    }
    let flags = u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]);
    let mut children = vec![
        integer_node(next_id, "Transaction ID", bytes, offset, 2),
        node(
            next_id,
            "Flags",
            Some(format!("0x{flags:04x}")),
            bounded_range(bytes, offset + 2, 2),
            Vec::new(),
        ),
        integer_node(next_id, "Questions", bytes, offset + 4, 2),
        integer_node(next_id, "Answer RRs", bytes, offset + 6, 2),
    ];
    if u16::from_be_bytes([bytes[offset + 4], bytes[offset + 5]]) > 0
        && let Some((name, consumed)) = dns_name(bytes, offset + 12)
    {
        children.push(node(
            next_id,
            "Query Name",
            Some(name),
            bounded_range(bytes, offset + 12, consumed),
            Vec::new(),
        ));
        if bytes.len() >= offset + 12 + consumed + 2 {
            children.push(integer_node(
                next_id,
                "Query Type",
                bytes,
                offset + 12 + consumed,
                2,
            ));
        }
    }
    nodes.push(node(
        next_id,
        "Domain Name System",
        Some(if flags & 0x8000 == 0 {
            "Query"
        } else {
            "Response"
        }),
        bounded_range(bytes, offset, bytes.len() - offset),
        children,
    ));
}

fn append_dhcp_details(
    bytes: &[u8],
    offset: usize,
    next_id: &Cell<u64>,
    nodes: &mut Vec<PacketDetailNode>,
) {
    if bytes.len() < offset + 240 {
        return;
    }
    nodes.push(node(
        next_id,
        "Dynamic Host Configuration Protocol",
        Some(format!("Opcode {}", bytes[offset])),
        bounded_range(bytes, offset, bytes.len() - offset),
        vec![
            node(
                next_id,
                "Opcode",
                Some(bytes[offset].to_string()),
                bounded_range(bytes, offset, 1),
                Vec::new(),
            ),
            integer_node(next_id, "Transaction ID", bytes, offset + 4, 4),
            node(
                next_id,
                "Client IP",
                Some(format_ipv4(&bytes[offset + 12..offset + 16])),
                bounded_range(bytes, offset + 12, 4),
                Vec::new(),
            ),
            node(
                next_id,
                "Your IP",
                Some(format_ipv4(&bytes[offset + 16..offset + 20])),
                bounded_range(bytes, offset + 16, 4),
                Vec::new(),
            ),
            node(
                next_id,
                "Client MAC",
                Some(format_mac(&bytes[offset + 28..offset + 34])),
                bounded_range(bytes, offset + 28, 6),
                Vec::new(),
            ),
        ],
    ));
}

fn append_gre_details(
    bytes: &[u8],
    offset: usize,
    next_id: &Cell<u64>,
    nodes: &mut Vec<PacketDetailNode>,
) {
    if bytes.len() < offset + 4 {
        return;
    }
    nodes.push(node(
        next_id,
        "Generic Routing Encapsulation",
        Some(format!(
            "Protocol 0x{:04x}",
            u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]])
        )),
        bounded_range(bytes, offset, 4),
        vec![
            integer_node(next_id, "Flags and Version", bytes, offset, 2),
            node(
                next_id,
                "Protocol Type",
                Some(format!(
                    "0x{:04x}",
                    u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]])
                )),
                bounded_range(bytes, offset + 2, 2),
                Vec::new(),
            ),
        ],
    ));
}

fn append_vxlan_details(
    bytes: &[u8],
    offset: usize,
    next_id: &Cell<u64>,
    nodes: &mut Vec<PacketDetailNode>,
) {
    if bytes.len() < offset + 8 {
        return;
    }
    let vni = u32::from_be_bytes([0, bytes[offset + 4], bytes[offset + 5], bytes[offset + 6]]);
    nodes.push(node(
        next_id,
        "Virtual eXtensible LAN",
        Some(format!("VNI {vni}")),
        bounded_range(bytes, offset, 8),
        vec![
            node(
                next_id,
                "Flags",
                Some(format!("0x{:02x}", bytes[offset])),
                bounded_range(bytes, offset, 1),
                Vec::new(),
            ),
            node(
                next_id,
                "VNI",
                Some(vni.to_string()),
                bounded_range(bytes, offset + 4, 3),
                Vec::new(),
            ),
        ],
    ));
}

fn integer_node(
    next_id: &Cell<u64>,
    label: &str,
    bytes: &[u8],
    offset: usize,
    length: usize,
) -> PacketDetailNode {
    let value = bytes
        .get(offset..offset.saturating_add(length))
        .map(|value| {
            value
                .iter()
                .fold(0_u64, |total, byte| (total << 8) | u64::from(*byte))
                .to_string()
        });
    node(
        next_id,
        label,
        value,
        bounded_range(bytes, offset, length),
        Vec::new(),
    )
}

fn bounded_range(bytes: &[u8], offset: usize, length: usize) -> Option<ByteRange> {
    offset
        .checked_add(length)
        .filter(|end| *end <= bytes.len())
        .map(|_| ByteRange { offset, length })
}

fn format_ipv4(bytes: &[u8]) -> String {
    format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3])
}

fn format_ipv6(bytes: &[u8]) -> String {
    let mut octets = [0_u8; 16];
    octets.copy_from_slice(bytes);
    std::net::Ipv6Addr::from(octets).to_string()
}

pub(super) fn dns_name(bytes: &[u8], offset: usize) -> Option<(String, usize)> {
    let mut cursor = offset;
    let mut labels = Vec::new();
    for _ in 0..128 {
        let length = usize::from(*bytes.get(cursor)?);
        cursor += 1;
        if length == 0 {
            return Some((labels.join("."), cursor - offset));
        }
        if length > 63 || cursor - offset + length >= 255 {
            return None;
        }
        let label = bytes.get(cursor..cursor.checked_add(length)?)?;
        labels.push(String::from_utf8_lossy(label).into_owned());
        cursor += length;
    }
    None
}

fn node(
    next_id: &Cell<u64>,
    label: impl Into<Arc<str>>,
    value: Option<impl Into<Arc<str>>>,
    byte_range: Option<ByteRange>,
    children: Vec<PacketDetailNode>,
) -> PacketDetailNode {
    let id = next_id.get();
    next_id.set(id.saturating_add(1));
    PacketDetailNode {
        id: DetailNodeId(id),
        label: label.into(),
        value: value.map(Into::into),
        byte_range,
        children: Arc::from(children),
        severity: DetailSeverity::Normal,
    }
}

fn format_mac(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}
