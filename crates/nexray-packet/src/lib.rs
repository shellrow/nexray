//! Ethernet packet summaries, protocol details, and checksum verification.
//!
//! [`decode_packet`] retains the supplied bytes and records parse failures in
//! [`PacketRecord::parse_status`]. Call [`decode_details`] and [`verify_checksums`]
//! when inspecting a packet; summary decoding does not compute them.

pub mod layout;

use std::cell::Cell;
use std::net::IpAddr;
use std::sync::Arc;

use bytes::Bytes;
use nex_packet::arp::ArpPacket;
use nex_packet::dns::DnsPacket;
use nex_packet::ethernet::{EtherType, EthernetPacket};
use nex_packet::frame::{FrameSlice, ParseOption};
use nex_packet::icmp::IcmpPacket;
use nex_packet::icmpv6::Icmpv6Packet;
use nex_packet::ipv4::Ipv4Packet;
use nex_packet::ipv6::Ipv6Packet;
use nex_packet::packet::Packet as _;
use nex_packet::parse::ParseError;
use nex_packet::tcp::TcpPacket;
use nex_packet::udp::UdpPacket;
use nex_packet::vlan::VlanPacket;
use nexray_core::{
    ByteRange, CaptureTimestamp, DetailNodeId, DetailSeverity, EndpointSummary, PacketDetailNode,
    PacketId, PacketParseIssue, PacketParseStatus, PacketRecord, PacketSummary, ProtocolId,
    TcpFlagsSummary,
};

/// Decodes one captured Ethernet frame without copying its retained bytes.
pub fn decode_packet(
    id: PacketId,
    timestamp: CaptureTimestamp,
    original_len: u32,
    bytes: Bytes,
) -> PacketRecord {
    let captured_len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    let (summary, parse_status) = match decode_summary(&bytes) {
        Ok(summary) => {
            let status = if captured_len < original_len {
                PacketParseStatus::Truncated(PacketParseIssue {
                    message: Arc::from(format!("Captured {captured_len} of {original_len} bytes")),
                })
            } else if summary.protocol == ProtocolId::Arp && summary.source.ip.is_none() {
                PacketParseStatus::Unsupported
            } else {
                PacketParseStatus::Parsed
            };
            (summary, status)
        }
        Err(error) => {
            let status = parse_status(&error);
            let summary = PacketSummary {
                info: Arc::from(error.to_string()),
                ..PacketSummary::default()
            };
            (summary, status)
        }
    };
    PacketRecord {
        id,
        source_interface: None,
        source_timestamp_resolution: None,
        pcapng: None,
        timestamp,
        original_len,
        captured_len,
        bytes,
        summary,
        parse_status,
    }
}

/// Decodes a summary from borrowed Ethernet frame bytes.
pub fn decode_summary(bytes: &[u8]) -> Result<PacketSummary, ParseError> {
    // The owned backend parsers copy the entire trailing payload. Pass only
    // the fixed headers and borrow the remaining frame directly.
    let ethernet = EthernetPacket::try_from_buf(&bytes[..bytes.len().min(14)])?;
    let mut summary = PacketSummary {
        protocol: ProtocolId::Ethernet,
        source: EndpointSummary {
            mac: Some(Arc::from(ethernet.source().to_string())),
            ip: None,
        },
        destination: EndpointSummary {
            mac: Some(Arc::from(ethernet.destination().to_string())),
            ip: None,
        },
        info: Arc::from(format!("EtherType {}", ethernet.ethertype())),
        ..PacketSummary::default()
    };

    let mut network = &bytes[14..];
    let mut ethertype = ethernet.ethertype();
    for _ in 0..2 {
        if !matches!(
            ethertype,
            EtherType::Vlan | EtherType::PBridge | EtherType::QinQ
        ) {
            break;
        }
        let vlan = VlanPacket::try_from_buf(&network[..network.len().min(4)])?;
        summary.vlan_id.get_or_insert(vlan.header.vlan_id);
        summary.protocol = ProtocolId::Vlan;
        summary.info = Arc::from(format!("VLAN {}", vlan.header.vlan_id));
        ethertype = vlan.header.ethertype;
        network = &network[4..];
    }

    match ethertype {
        EtherType::Arp => decode_arp(network, summary),
        EtherType::Ipv4 | EtherType::Ipv6 => decode_ip(network, summary, ethertype),
        _ => Ok(summary),
    }
}

fn decode_arp(bytes: &[u8], mut summary: PacketSummary) -> Result<PacketSummary, ParseError> {
    let expected = bytes.get(4..6).map_or(8, |lengths| {
        8 + 2 * (usize::from(lengths[0]) + usize::from(lengths[1]))
    });
    if bytes.len() < expected {
        return Err(ParseError::BufferTooShort {
            context: "ARP addresses",
            minimum: expected,
            actual: bytes.len(),
        });
    }
    if !arp_has_ethernet_ipv4_addresses(bytes) {
        summary.protocol = ProtocolId::Arp;
        summary.info = Arc::from("Unsupported ARP address format");
        return Ok(summary);
    }
    let arp = ArpPacket::try_from_buf(&bytes[..28])?;
    let source = arp.header.sender_proto_addr;
    let destination = arp.header.target_proto_addr;
    summary.protocol = ProtocolId::Arp;
    summary.source.ip = Some(IpAddr::V4(source));
    summary.destination.ip = Some(IpAddr::V4(destination));
    summary.info = Arc::from(format!(
        "{:?} {source} → {destination}",
        arp.header.operation
    ));
    Ok(summary)
}

fn arp_has_ethernet_ipv4_addresses(bytes: &[u8]) -> bool {
    bytes.get(..6) == Some(&[0, 1, 8, 0, 6, 4])
}

fn decode_ip(
    bytes: &[u8],
    mut summary: PacketSummary,
    ethertype: EtherType,
) -> Result<PacketSummary, ParseError> {
    let version = if ethertype == EtherType::Ipv4 { 4 } else { 6 };
    if bytes.first().is_some_and(|byte| byte >> 4 != version) {
        return Err(ParseError::Malformed {
            context: "EtherType/IP version mismatch",
        });
    }
    let frame = FrameSlice::try_from_buf(
        bytes,
        ParseOption {
            from_ip_packet: true,
            offset: 0,
        },
    )?;
    let network = frame.network.unwrap_or(bytes);
    match bytes.first().map(|value| value >> 4) {
        Some(4) => {
            let ip = Ipv4Packet::try_from_buf(network)?;
            summary.protocol = ProtocolId::Ipv4;
            summary.source.ip = Some(IpAddr::V4(ip.header.source));
            summary.destination.ip = Some(IpAddr::V4(ip.header.destination));
        }
        Some(6) => {
            let ip = Ipv6Packet::try_from_buf(network)?;
            summary.protocol = ProtocolId::Ipv6;
            summary.source.ip = Some(IpAddr::V6(ip.header.source));
            summary.destination.ip = Some(IpAddr::V6(ip.header.destination));
        }
        _ => {
            return Err(ParseError::Malformed {
                context: "IP version",
            });
        }
    }

    // The backend retains the IP protocol on non-initial fragments. Their
    // payload is not a transport header and must not produce ports or flags.
    let ethertype = if bytes[0] >> 4 == 4 { 0x0800 } else { 0x86dd };
    let layout = layout::network_layout(bytes, 0, ethertype).ok_or(ParseError::Malformed {
        context: "IP packet layout",
    })?;
    let protocol = layout.ip_protocol;
    summary.ip_protocol = protocol;
    // FrameSlice exposes only transport headers. Protocol parsers need the
    // complete message, bounded by the IP length rather than Ethernet padding.
    // Its network slice includes IPv4 options and IPv6 extension headers.
    let transport_start = network.len();
    let transport_length = frame.transport.map_or(0, <[u8]>::len) + frame.payload.len();
    let transport = bytes
        .get(transport_start..transport_start + transport_length)
        .ok_or(ParseError::Malformed {
            context: "IP transport boundary",
        })?;
    match protocol {
        Some(6) => decode_tcp(transport, summary),
        Some(17) => decode_udp(transport, summary),
        Some(1) => {
            let packet = IcmpPacket::try_from_buf(transport)?;
            summary.protocol = ProtocolId::Icmp;
            summary.info = Arc::from(format!("{:?}", packet.header.icmp_type));
            Ok(summary)
        }
        Some(58) => {
            let packet = Icmpv6Packet::try_from_buf(transport)?;
            summary.protocol = if transport
                .first()
                .is_some_and(|icmp_type| matches!(icmp_type, 133..=137))
            {
                ProtocolId::Ndp
            } else {
                ProtocolId::Icmpv6
            };
            summary.info = Arc::from(format!("{:?}", packet.header.icmpv6_type));
            Ok(summary)
        }
        Some(47) => {
            summary.protocol = ProtocolId::Gre;
            summary.info = Arc::from("Generic Routing Encapsulation");
            Ok(summary)
        }
        _ => {
            summary.info = Arc::from(format!(
                "IP protocol {}",
                protocol.map_or_else(|| "unknown".to_owned(), |value| value.to_string())
            ));
            Ok(summary)
        }
    }
}

fn decode_tcp(bytes: &[u8], mut summary: PacketSummary) -> Result<PacketSummary, ParseError> {
    let tcp = TcpPacket::try_from_buf(bytes)?;
    let flags = TcpFlagsSummary::from_bits(tcp.header.flags);
    summary.src_port = Some(tcp.header.source);
    summary.dst_port = Some(tcp.header.destination);
    summary.tcp_flags = Some(flags);
    summary.tcp_sequence = Some(tcp.header.sequence);
    summary.tcp_acknowledgment = Some(tcp.header.acknowledgement);
    summary.protocol = ProtocolId::Tcp;
    let labels = flags.labels().collect::<Vec<_>>().join(", ");
    summary.info = Arc::from(format!(
        "{} → {} [{}] Seq={} Ack={}",
        tcp.header.source,
        tcp.header.destination,
        labels,
        tcp.header.sequence,
        tcp.header.acknowledgement
    ));
    Ok(summary)
}

fn decode_udp(bytes: &[u8], mut summary: PacketSummary) -> Result<PacketSummary, ParseError> {
    if bytes.len() < 8 {
        return Err(ParseError::BufferTooShort {
            context: "UDP header",
            minimum: 8,
            actual: bytes.len(),
        });
    }
    let source = u16::from_be_bytes([bytes[0], bytes[1]]);
    let destination = u16::from_be_bytes([bytes[2], bytes[3]]);
    let declared_length = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
    if declared_length < 8 {
        return Err(ParseError::Malformed {
            context: "UDP length",
        });
    }
    let payload_end = declared_length.min(bytes.len());
    let payload = &bytes[8..payload_end];
    let truncated = declared_length > bytes.len();
    summary.src_port = Some(source);
    summary.dst_port = Some(destination);
    summary.protocol = ProtocolId::Udp;
    summary.info = Arc::from(format!(
        "{} → {} Len={}{}",
        source,
        destination,
        declared_length,
        if truncated { " [Truncated]" } else { "" }
    ));

    if source == 53 || destination == 53 {
        if let Ok(dns) = DnsPacket::try_from_buf(payload) {
            summary.protocol = ProtocolId::Dns;
            let kind = if dns.header.is_response != 0 {
                "response"
            } else {
                "query"
            };
            let name = dns
                .queries
                .first()
                .map(|query| {
                    query
                        .qname_parsed()
                        .unwrap_or_else(|_| "<invalid name>".to_owned())
                })
                .unwrap_or_else(|| "<no question>".to_owned());
            summary.info = Arc::from(format!("Standard {kind} {name}"));
        }
    } else if matches!(source, 67 | 68) || matches!(destination, 67 | 68) {
        summary.protocol = ProtocolId::Dhcp;
        summary.info = Arc::from(format!("DHCP {source} → {destination}"));
    } else if destination == 4789 || source == 4789 {
        summary.protocol = ProtocolId::Vxlan;
        summary.info = Arc::from("Virtual eXtensible LAN");
    }
    Ok(summary)
}

fn parse_status(error: &ParseError) -> PacketParseStatus {
    let issue = PacketParseIssue {
        message: Arc::from(error.to_string()),
    };
    match error {
        ParseError::BufferTooShort { .. } | ParseError::Truncated { .. } => {
            PacketParseStatus::Truncated(issue)
        }
        _ => PacketParseStatus::Malformed(issue),
    }
}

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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChecksumStatus {
    Valid,
    Invalid,
    NotPresent,
    IndeterminatePossibleOffload,
}

impl ChecksumStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Valid => "Valid",
            Self::Invalid => "Invalid",
            Self::NotPresent => "Not present",
            Self::IndeterminatePossibleOffload => "Unverified (capture offload may apply)",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChecksumVerification {
    pub protocol: &'static str,
    pub status: ChecksumStatus,
    pub byte_range: ByteRange,
}

/// Validates supported checksums in a complete captured IPv4 or IPv6 packet.
///
/// Records without a source interface are treated as live captures: mismatches
/// are indeterminate because checksum offload may apply. File callers must retain
/// the reader's source interface to classify mismatches as invalid.
/// Transport checksums are skipped for fragments and IPv6 extension headers.
pub fn verify_checksums(record: &PacketRecord) -> Vec<ChecksumVerification> {
    let bytes = record.bytes.as_ref();
    let Some((network_offset, ethertype)) = network_offset(bytes) else {
        return Vec::new();
    };
    let definitive = record.source_interface.is_some();
    match ethertype {
        0x0800 => verify_ipv4_checksums(bytes, network_offset, definitive),
        0x86dd => verify_ipv6_checksums(bytes, network_offset, definitive),
        _ => Vec::new(),
    }
}

fn network_offset(bytes: &[u8]) -> Option<(usize, u16)> {
    if bytes.len() < 14 {
        return None;
    }
    let mut offset = 14_usize;
    let mut ethertype = u16::from_be_bytes([bytes[12], bytes[13]]);
    for _ in 0..2 {
        if !matches!(ethertype, 0x8100 | 0x88a8 | 0x9100) {
            break;
        }
        let header = bytes.get(offset..offset.checked_add(4)?)?;
        ethertype = u16::from_be_bytes([header[2], header[3]]);
        offset = offset.checked_add(4)?;
    }
    Some((offset, ethertype))
}

fn mismatch_status(definitive: bool) -> ChecksumStatus {
    if definitive {
        ChecksumStatus::Invalid
    } else {
        ChecksumStatus::IndeterminatePossibleOffload
    }
}

fn compared_status(observed: u16, calculated: u16, definitive: bool) -> ChecksumStatus {
    if observed == calculated {
        ChecksumStatus::Valid
    } else {
        mismatch_status(definitive)
    }
}

fn verify_ipv4_checksums(
    bytes: &[u8],
    offset: usize,
    definitive: bool,
) -> Vec<ChecksumVerification> {
    let Some(minimum) = bytes.get(offset..offset.saturating_add(20)) else {
        return Vec::new();
    };
    let header_length = usize::from(minimum[0] & 0x0f).saturating_mul(4);
    let total_length = usize::from(u16::from_be_bytes([minimum[2], minimum[3]]));
    if header_length < 20 || total_length < header_length {
        return Vec::new();
    }
    let Some(packet_bytes) = bytes.get(offset..offset.saturating_add(total_length)) else {
        return Vec::new();
    };
    let Ok(ip) = Ipv4Packet::try_from_buf(packet_bytes) else {
        return Vec::new();
    };
    let mut results = vec![ChecksumVerification {
        protocol: "IPv4",
        status: compared_status(
            ip.header.checksum,
            nex_packet::util::checksum(&packet_bytes[..header_length], 5),
            definitive,
        ),
        byte_range: ByteRange {
            offset: offset + 10,
            length: 2,
        },
    }];
    // A fragment is not a complete transport segment; its checksum cannot be
    // classified without reassembly, even if a transport header is present.
    if u16::from_be_bytes([minimum[6], minimum[7]]) & 0x3fff != 0 {
        return results;
    }
    let transport = &packet_bytes[header_length..];
    append_transport_checksum(
        &mut results,
        transport,
        offset + header_length,
        minimum[9],
        IpAddr::V4(ip.header.source),
        IpAddr::V4(ip.header.destination),
        definitive,
    );
    results
}

fn verify_ipv6_checksums(
    bytes: &[u8],
    offset: usize,
    definitive: bool,
) -> Vec<ChecksumVerification> {
    let Some(header) = bytes.get(offset..offset.saturating_add(40)) else {
        return Vec::new();
    };
    let payload_length = usize::from(u16::from_be_bytes([header[4], header[5]]));
    let Some(packet_bytes) = bytes.get(offset..offset.saturating_add(40 + payload_length)) else {
        return Vec::new();
    };
    let Ok(ip) = Ipv6Packet::try_from_buf(packet_bytes) else {
        return Vec::new();
    };
    let mut results = Vec::new();
    append_transport_checksum(
        &mut results,
        &packet_bytes[40..],
        offset + 40,
        header[6],
        IpAddr::V6(ip.header.source),
        IpAddr::V6(ip.header.destination),
        definitive,
    );
    results
}

fn transport_checksum(
    bytes: &[u8],
    skipword: usize,
    source: &IpAddr,
    destination: &IpAddr,
    protocol: nex_packet::ip::IpNextProtocol,
) -> u16 {
    match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            nex_packet::util::ipv4_checksum(bytes, skipword, &[], source, destination, protocol)
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            nex_packet::util::ipv6_checksum(bytes, skipword, &[], source, destination, protocol)
        }
        _ => 0,
    }
}

fn append_transport_checksum(
    results: &mut Vec<ChecksumVerification>,
    bytes: &[u8],
    offset: usize,
    protocol: u8,
    source: IpAddr,
    destination: IpAddr,
    definitive: bool,
) {
    let verification = match protocol {
        6 => TcpPacket::try_from_buf(bytes)
            .ok()
            .map(|packet| ChecksumVerification {
                protocol: "TCP",
                status: compared_status(
                    packet.header.checksum,
                    transport_checksum(
                        bytes,
                        8,
                        &source,
                        &destination,
                        nex_packet::ip::IpNextProtocol::Tcp,
                    ),
                    definitive,
                ),
                byte_range: ByteRange {
                    offset: offset + 16,
                    length: 2,
                },
            }),
        17 => UdpPacket::try_from_buf(bytes).ok().map(|packet| {
            let observed = packet.header.checksum;
            ChecksumVerification {
                protocol: "UDP",
                status: if observed == 0 && source.is_ipv4() {
                    ChecksumStatus::NotPresent
                } else {
                    compared_status(
                        observed,
                        nex_packet::udp::checksum(&packet, &source, &destination),
                        definitive,
                    )
                },
                byte_range: ByteRange {
                    offset: offset + 6,
                    length: 2,
                },
            }
        }),
        1 => IcmpPacket::try_from_buf(bytes)
            .ok()
            .map(|packet| ChecksumVerification {
                protocol: "ICMP",
                status: compared_status(
                    packet.header.checksum,
                    nex_packet::util::checksum(bytes, 1),
                    definitive,
                ),
                byte_range: ByteRange {
                    offset: offset + 2,
                    length: 2,
                },
            }),
        58 => match (source, destination) {
            (IpAddr::V6(source), IpAddr::V6(destination)) => Icmpv6Packet::try_from_buf(bytes)
                .ok()
                .map(|packet| ChecksumVerification {
                    protocol: "ICMPv6",
                    status: compared_status(
                        packet.header.checksum,
                        nex_packet::util::ipv6_checksum(
                            bytes,
                            1,
                            &[],
                            &source,
                            &destination,
                            nex_packet::ip::IpNextProtocol::Icmpv6,
                        ),
                        definitive,
                    ),
                    byte_range: ByteRange {
                        offset: offset + 2,
                        length: 2,
                    },
                }),
            _ => None,
        },
        _ => None,
    };
    if let Some(verification) = verification {
        results.push(verification);
    }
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

fn append_dns_details(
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

fn dns_name(bytes: &[u8], offset: usize) -> Option<(String, usize)> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arp_address_formats_are_validated_before_reading_fixed_offsets() {
        let mut frame = vec![0_u8; 42];
        frame[12..14].copy_from_slice(&0x0806_u16.to_be_bytes());
        frame[14..20].copy_from_slice(&[0, 1, 8, 0, 6, 4]);
        for (offset, value) in [(15, 2), (17, 1), (18, 4), (19, 1)] {
            let mut bytes = frame.clone();
            bytes[offset] = value;
            let packet = decode_packet(
                PacketId(1),
                CaptureTimestamp::UNIX_EPOCH,
                bytes.len() as u32,
                Bytes::from(bytes),
            );
            assert_eq!(packet.parse_status, PacketParseStatus::Unsupported);
            assert!(packet.summary.source.ip.is_none());
            assert!(
                !decode_details(&packet)
                    .iter()
                    .any(|node| node.label.as_ref() == "Address Resolution Protocol")
            );
        }
        frame[18] = 255;
        let packet = decode_packet(
            PacketId(1),
            CaptureTimestamp::UNIX_EPOCH,
            frame.len() as u32,
            Bytes::from(frame),
        );
        assert!(matches!(
            packet.parse_status,
            PacketParseStatus::Truncated(_)
        ));
    }

    #[test]
    fn oversized_dns_names_and_incomplete_answers_are_not_decoded_as_valid() {
        let mut name = Vec::new();
        for len in [63, 63, 63, 61] {
            name.push(len);
            name.extend(std::iter::repeat_n(b'a', usize::from(len)));
        }
        name.push(0);
        assert_eq!(dns_name(&name, 0).expect("maximum name").1, 255);
        name[192] += 1;
        name.push(0);
        assert!(dns_name(&name, 0).is_none());

        let mut udp = vec![0, 53, 0, 1, 0, 20, 0, 0];
        udp.extend_from_slice(&[0, 1, 0x80, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0]);
        let summary = decode_summary(&ip_frame(false, false, 17, &udp)).expect("UDP");
        assert_eq!(summary.protocol, ProtocolId::Udp);
    }

    #[test]
    fn dns_response_without_questions_does_not_label_an_answer_as_a_query() {
        let mut message = vec![0_u8; 12];
        message[2] = 0x80;
        message[7] = 1;
        message.extend_from_slice(&[1, b'a', 0, 0, 1, 0, 1]);
        for questions in [0, 1] {
            message[5] = questions;
            let mut nodes = Vec::new();
            append_dns_details(&message, 0, &Cell::new(0), &mut nodes);
            assert_eq!(
                nodes[0]
                    .children
                    .iter()
                    .any(|node| node.label.as_ref() == "Query Name"),
                questions == 1
            );
        }
    }

    #[test]
    fn snapshot_truncation_preserves_summary_and_reports_truncated_status() {
        let bytes = tcp_frame();
        let packet = decode_packet(
            PacketId(1),
            CaptureTimestamp::UNIX_EPOCH,
            bytes.len() as u32 + 100,
            bytes,
        );
        assert_eq!(packet.summary.protocol, ProtocolId::Tcp);
        assert!(matches!(
            packet.parse_status,
            PacketParseStatus::Truncated(_)
        ));
    }

    fn ip_frame(ipv6: bool, extension: bool, protocol: u8, transport: &[u8]) -> Vec<u8> {
        let mut frame = vec![0; 14];
        frame[12..14].copy_from_slice(&(if ipv6 { 0x86dd_u16 } else { 0x0800 }).to_be_bytes());
        let mut ip = if ipv6 { vec![0; 40] } else { vec![0; 20] };
        if ipv6 {
            ip[0] = 0x60;
            ip[4..6].copy_from_slice(
                &((transport.len() + if extension { 8 } else { 0 }) as u16).to_be_bytes(),
            );
            ip[6] = if extension { 0 } else { protocol };
            ip[7] = 64;
            ip[23] = 1;
            ip[39] = 1;
            if extension {
                ip.extend_from_slice(&[protocol, 0, 0, 0, 0, 0, 0, 0]);
            }
        } else {
            ip[0] = if extension { 0x46 } else { 0x45 };
            ip[2..4].copy_from_slice(
                &((20 + transport.len() + if extension { 4 } else { 0 }) as u16).to_be_bytes(),
            );
            ip[8] = 64;
            ip[9] = protocol;
            ip[12..16].copy_from_slice(&[127, 0, 0, 1]);
            ip[16..20].copy_from_slice(&[127, 0, 0, 1]);
            if extension {
                ip.extend_from_slice(&[1, 1, 0, 0]);
            }
        }
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(transport);
        frame
    }

    fn frame_details(frame: Vec<u8>) -> Arc<[PacketDetailNode]> {
        decode_details(&decode_packet(
            PacketId(1),
            CaptureTimestamp::UNIX_EPOCH,
            frame.len() as u32,
            Bytes::from(frame),
        ))
    }

    #[test]
    fn ip_version_must_match_ethernet_type() {
        let mut frame = tcp_frame().to_vec();
        frame[12..14].copy_from_slice(&0x86dd_u16.to_be_bytes());
        assert!(decode_summary(&frame).is_err());
    }

    #[test]
    fn non_initial_fragments_do_not_decode_payload_as_transport() {
        let mut ipv4 = tcp_frame().to_vec();
        ipv4[20..22].copy_from_slice(&1_u16.to_be_bytes());
        let mut ipv6 = vec![0; 14 + 40 + 8];
        ipv6[12..14].copy_from_slice(&0x86dd_u16.to_be_bytes());
        ipv6[14] = 0x60;
        ipv6[18..20].copy_from_slice(&28_u16.to_be_bytes());
        ipv6[20] = 44;
        ipv6[54] = 6;
        ipv6[56..58].copy_from_slice(&8_u16.to_be_bytes());
        ipv6.extend_from_slice(&tcp_frame()[34..54]);
        for frame in [ipv4, ipv6] {
            let summary = decode_summary(&frame).expect("IP fragment");
            assert!(summary.src_port.is_none());
            assert!(summary.dst_port.is_none());
            assert!(summary.tcp_flags.is_none());
        }
    }

    #[test]
    fn stacked_vlan_summary_matches_layout_and_details() {
        let original = tcp_frame();
        for outer_type in [0x8100_u16, 0x88a8, 0x9100] {
            let mut frame = original[..12].to_vec();
            frame.extend_from_slice(&outer_type.to_be_bytes());
            frame.extend_from_slice(&[0, 100, 0x81, 0, 0, 200]);
            frame.extend_from_slice(&original[12..]);
            let summary = decode_summary(&frame).expect("stacked VLAN TCP");
            assert_eq!(summary.protocol, ProtocolId::Tcp);
            assert_eq!(summary.vlan_id, Some(100));
            assert_eq!(
                summary.src_port,
                decode_summary(&original).expect("TCP").src_port
            );
            assert_eq!(
                layout::packet_layout(&frame)
                    .expect("layout")
                    .transport_offset,
                42
            );
            let record = decode_packet(
                PacketId(1),
                CaptureTimestamp::UNIX_EPOCH,
                frame.len() as u32,
                Bytes::from(frame),
            );
            let details = decode_details(&record);
            assert_eq!(
                details
                    .iter()
                    .filter(|node| node.label.as_ref() == "802.1Q Virtual LAN")
                    .count(),
                2
            );
        }
    }

    #[test]
    fn payload_selection_excludes_headers_options_and_padding() {
        for ipv6 in [false, true] {
            for extension in [false, true] {
                for tcp in [false, true] {
                    for payload_length in [0, 5, 100] {
                        let header_length = if tcp { 32 } else { 8 };
                        let mut transport = vec![0; header_length + payload_length];
                        if tcp {
                            transport[12] = 0x80;
                        } else {
                            transport[4..6]
                                .copy_from_slice(&((8 + payload_length) as u16).to_be_bytes());
                        }
                        let mut frame =
                            ip_frame(ipv6, extension, if tcp { 6 } else { 17 }, &transport);
                        let payload_offset = frame.len() - payload_length;
                        frame.extend_from_slice(&[0xff; 32]);
                        let details = frame_details(frame);
                        let protocol = details
                            .iter()
                            .find(|node| {
                                node.label.as_ref()
                                    == if tcp {
                                        "Transmission Control Protocol"
                                    } else {
                                        "User Datagram Protocol"
                                    }
                            })
                            .expect("transport details");
                        assert_eq!(
                            protocol.byte_range.as_ref().expect("header range").length,
                            header_length
                        );
                        let payload = protocol
                            .children
                            .iter()
                            .find(|node| node.label.ends_with("Payload"));
                        let data = details.iter().find(|node| node.label.starts_with("Data ("));
                        if payload_length == 0 {
                            assert!(payload.is_none());
                            assert!(data.is_none());
                        } else {
                            let expected = ByteRange {
                                offset: payload_offset,
                                length: payload_length,
                            };
                            assert_eq!(
                                payload.expect("payload field").byte_range,
                                Some(expected.clone())
                            );
                            assert_eq!(data.expect("data layer").byte_range, Some(expected));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn truncated_payload_and_udp_length_bound_the_data_range() {
        for tcp in [false, true] {
            let mut transport = vec![0; if tcp { 25 } else { 13 }];
            if tcp {
                transport[12] = 0x50;
            } else {
                transport[4..6].copy_from_slice(&13_u16.to_be_bytes());
            }
            let mut frame = ip_frame(false, false, if tcp { 6 } else { 17 }, &transport);
            frame.truncate(frame.len() - 3);
            let length = frame.len();
            let details = frame_details(frame);
            let data = details
                .iter()
                .find(|node| node.label.as_ref() == "Data (2 bytes)")
                .expect("captured payload");
            assert_eq!(
                data.byte_range,
                Some(ByteRange {
                    offset: length - 2,
                    length: 2
                })
            );
        }
        let udp = [0, 1, 0, 2, 0, 10, 0, 0, 42, 43, 99, 99];
        let details = frame_details(ip_frame(false, false, 17, &udp));
        assert!(
            details
                .iter()
                .any(|node| node.label.as_ref() == "Data (2 bytes)")
        );
    }

    #[test]
    fn invalid_transport_headers_and_non_initial_fragments_have_no_payload_field() {
        let mut tcp = vec![0; 24];
        for data_offset in [0x10, 0xf0] {
            tcp[12] = data_offset;
            let details = frame_details(ip_frame(false, false, 6, &tcp));
            assert!(!details.iter().any(|node| node.label.starts_with("Data (")));
        }
        for ipv6 in [false, true] {
            let mut frame = ip_frame(ipv6, false, 6, &tcp);
            if ipv6 {
                frame[20] = 44;
                frame[18..20].copy_from_slice(&32_u16.to_be_bytes());
                frame.splice(54..54, [6, 0, 0, 8, 0, 0, 0, 1]);
            } else {
                frame[20..22].copy_from_slice(&1_u16.to_be_bytes());
            }
            let details = frame_details(frame);
            assert!(
                !details
                    .iter()
                    .any(|node| node.label.as_ref() == "Transmission Control Protocol")
            );
            assert!(
                details
                    .iter()
                    .any(|node| node.label.as_ref() == "Data (24 bytes)")
            );
        }
    }

    #[test]
    fn echo_summaries_include_complete_icmp_messages() {
        for ipv6 in [false, true] {
            for extension in [false, true] {
                for reply in [false, true] {
                    let kind = match (ipv6, reply) {
                        (false, false) => 8,
                        (false, true) => 0,
                        (true, false) => 128,
                        (true, true) => 129,
                    };
                    let frame = ip_frame(
                        ipv6,
                        extension,
                        if ipv6 { 58 } else { 1 },
                        &[kind, 0, 0, 0, 0, 1, 0, 2, 42],
                    );
                    let summary = decode_summary(&frame).expect("valid echo message");
                    assert_eq!(
                        summary.protocol,
                        if ipv6 {
                            ProtocolId::Icmpv6
                        } else {
                            ProtocolId::Icmp
                        }
                    );
                    assert_eq!(
                        summary.info.as_ref(),
                        if reply { "EchoReply" } else { "EchoRequest" }
                    );
                    assert!(summary.source.ip.expect("source address").is_loopback());
                }
            }
        }
    }

    #[test]
    fn udp_application_summaries_include_payload_but_not_ethernet_padding() {
        let dns = [
            0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 4, b't', b'e', b's', b't', 0, 0, 1, 0, 1,
        ];
        let mut udp = vec![0xc0, 0x01, 0, 53, 0, 0, 0, 0];
        udp[4..6].copy_from_slice(&((8 + dns.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&dns);
        for ipv6 in [false, true] {
            for extension in [false, true] {
                let mut frame = ip_frame(ipv6, extension, 17, &udp);
                frame.extend_from_slice(&[0xff; 32]);
                let summary = decode_summary(&frame).expect("valid DNS datagram");
                assert_eq!(summary.protocol, ProtocolId::Dns);
                assert_eq!(summary.dst_port, Some(53));
                assert_eq!(summary.info.as_ref(), "Standard query test");
                let truncated = ip_frame(ipv6, extension, 17, &udp[..8]);
                assert_eq!(
                    decode_summary(&truncated)
                        .expect("truncated UDP summary")
                        .protocol,
                    ProtocolId::Udp
                );
            }
        }
    }

    fn tcp_frame() -> Bytes {
        Bytes::from_static(&[
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00, 0x45, 0, 0, 40, 0, 1, 0x40, 0, 64, 6,
            0, 0, 192, 168, 1, 1, 192, 168, 1, 2, 0x01, 0xbb, 0xcb, 0xb0, 0, 0, 0, 1, 0, 0, 0, 0,
            0x50, 0x02, 0x20, 0, 0, 0, 0, 0,
        ])
    }

    #[test]
    fn ipv4_options_checksum_uses_original_validated_bytes() {
        let mut frame = tcp_frame().to_vec();
        frame[14] = 0x47;
        frame[16..18].copy_from_slice(&48_u16.to_be_bytes());
        frame.splice(34..34, [1, 1, 0, 0, 0, 0, 0, 0]);
        let checksum = nex_packet::util::checksum(&frame[14..42], 5);
        frame[24..26].copy_from_slice(&checksum.to_be_bytes());
        let mut packet = decode_packet(
            PacketId(1),
            CaptureTimestamp::UNIX_EPOCH,
            frame.len() as u32,
            Bytes::from(frame),
        );
        packet.source_interface = Some(nexray_core::SessionInterfaceId(0));
        assert_eq!(verify_checksums(&packet)[0].status, ChecksumStatus::Valid);
        let _ = decode_details(&packet);
    }

    #[test]
    fn decodes_ipv4_tcp_summary() {
        let summary = decode_summary(&tcp_frame()).expect("valid test frame");
        assert_eq!(summary.protocol, ProtocolId::Tcp);
        assert_eq!(summary.src_port, Some(443));
        assert_eq!(summary.dst_port, Some(52_144));
        assert!(summary.tcp_flags.expect("flags").syn);
    }

    #[test]
    fn truncated_input_becomes_packet_condition() {
        let record = decode_packet(
            PacketId(1),
            CaptureTimestamp::UNIX_EPOCH,
            3,
            Bytes::from_static(&[1, 2, 3]),
        );
        assert!(matches!(
            record.parse_status,
            PacketParseStatus::Truncated(_)
        ));
    }

    #[test]
    fn detail_ranges_stay_inside_packet() {
        let record = decode_packet(PacketId(1), CaptureTimestamp::UNIX_EPOCH, 54, tcp_frame());
        fn assert_ranges(nodes: &[PacketDetailNode], packet_length: usize) {
            for detail in nodes {
                if let Some(range) = &detail.byte_range {
                    assert!(range.end().expect("bounded range") <= packet_length);
                }
                assert_ranges(&detail.children, packet_length);
            }
        }
        let details = decode_details(&record);
        assert_ranges(&details, record.bytes.len());
        let labels = details
            .iter()
            .map(|node| node.label.as_ref())
            .collect::<Vec<_>>();
        assert!(labels.contains(&"Internet Protocol Version 4"));
        assert!(labels.contains(&"Transmission Control Protocol"));
    }

    #[test]
    fn builtin_detail_decoder_uses_stable_unique_node_ids() {
        let record = decode_packet(PacketId(1), CaptureTimestamp::UNIX_EPOCH, 54, tcp_frame());
        fn collect_ids(nodes: &[PacketDetailNode], ids: &mut Vec<u64>) {
            for node in nodes {
                ids.push(node.id.0);
                collect_ids(&node.children, ids);
            }
        }
        let mut ids = Vec::new();
        collect_ids(&BuiltinProtocolDetailDecoder.decode(&record), &mut ids);
        let count = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), count);
        assert_eq!(ids.first(), Some(&1));
    }

    #[test]
    fn checksum_mismatches_are_indeterminate_for_live_capture_and_invalid_for_files() {
        let mut record = decode_packet(PacketId(1), CaptureTimestamp::UNIX_EPOCH, 54, tcp_frame());
        let live = verify_checksums(&record);
        assert_eq!(live.len(), 2);
        assert!(live.iter().all(|verification| {
            verification.status == ChecksumStatus::IndeterminatePossibleOffload
        }));

        record.source_interface = Some(nexray_core::SessionInterfaceId(0));
        let file = verify_checksums(&record);
        assert!(
            file.iter()
                .all(|verification| verification.status == ChecksumStatus::Invalid)
        );
    }

    #[test]
    fn malformed_and_truncated_golden_frames_remain_bounded_and_visible() {
        let mut invalid_ipv4_header = tcp_frame().to_vec();
        invalid_ipv4_header[14] = 0x41;
        let mut invalid_udp_length = tcp_frame().to_vec();
        invalid_udp_length[23] = 17;
        invalid_udp_length[34..42].copy_from_slice(&[0, 53, 0, 53, 0, 7, 0, 0]);
        let corpus = [
            ("empty", Vec::new()),
            ("truncated-ethernet", tcp_frame()[..13].to_vec()),
            ("invalid-ipv4-header-length", invalid_ipv4_header),
            ("invalid-udp-length", invalid_udp_length),
        ];
        for (index, (name, bytes)) in corpus.into_iter().enumerate() {
            let record = decode_packet(
                PacketId(index as u64 + 1),
                CaptureTimestamp::UNIX_EPOCH,
                bytes.len() as u32,
                Bytes::from(bytes),
            );
            assert!(
                !matches!(record.parse_status, PacketParseStatus::Parsed),
                "{name} unexpectedly parsed"
            );
            let details = decode_details(&record);
            assert!(details.len() <= 8, "{name} produced an unbounded root tree");
        }
    }
}
