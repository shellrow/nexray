use crate::layout;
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
use nex_packet::vlan::VlanPacket;
use nexray_core::{
    CaptureTimestamp, EndpointSummary, PacketId, PacketParseIssue, PacketParseStatus, PacketRecord,
    PacketSummary, ProtocolId, TcpFlagsSummary,
};
use std::net::IpAddr;
use std::sync::Arc;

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

pub(super) fn arp_has_ethernet_ipv4_addresses(bytes: &[u8]) -> bool {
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
