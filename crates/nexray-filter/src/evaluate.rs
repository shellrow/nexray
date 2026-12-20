use nexray_core::{PacketRecord, ProtocolId};
use nexray_packet::layout::packet_layout;
use std::net::IpAddr;

use super::{CompareOp, Expr, FieldId, Value};

pub(super) fn evaluate(expression: &Expr, packet: &PacketRecord) -> bool {
    match expression {
        Expr::Protocol(protocol) => protocol_present(*protocol, packet),
        Expr::Exists(field) => {
            field_value(*field, packet).is_some_and(|value| !matches!(value, Value::Boolean(false)))
        }
        Expr::Compare { field, op, value } => {
            field_value(*field, packet).is_some_and(|actual| compare(&actual, *op, value))
        }
        Expr::And(left, right) => evaluate(left, packet) && evaluate(right, packet),
        Expr::Or(left, right) => evaluate(left, packet) || evaluate(right, packet),
        Expr::Not(inner) => !evaluate(inner, packet),
    }
}

fn protocol_present(protocol: ProtocolId, packet: &PacketRecord) -> bool {
    let summary = &packet.summary;
    if summary.protocol == protocol {
        return true;
    }
    // A protocol predicate describes a layer, not only the highest decoded label.
    // In particular, DNS/DHCP/VXLAN conversations must still match `udp`.
    match protocol {
        ProtocolId::Ethernet => summary.source.mac.is_some() && summary.destination.mac.is_some(),
        ProtocolId::Vlan => summary.vlan_id.is_some(),
        ProtocolId::Ipv4 => {
            packet_layout(&packet.bytes).is_some_and(|layout| layout.ethertype == 0x0800)
        }
        ProtocolId::Ipv6 => {
            packet_layout(&packet.bytes).is_some_and(|layout| layout.ethertype == 0x86dd)
        }
        ProtocolId::Tcp => summary.ip_protocol == Some(6),
        ProtocolId::Udp => summary.ip_protocol == Some(17),
        ProtocolId::Icmpv6 => summary.ip_protocol == Some(58),
        _ => false,
    }
}

fn field_value(field: FieldId, packet: &PacketRecord) -> Option<Value> {
    let summary = &packet.summary;
    let layout = packet_layout(&packet.bytes);
    match field {
        FieldId::FrameNumber => Some(Value::Integer(packet.id.0)),
        FieldId::FrameLength => Some(Value::Integer(u64::from(packet.original_len))),
        FieldId::Protocol => Some(Value::Text(
            summary.protocol.display_name().to_ascii_lowercase(),
        )),
        FieldId::EthernetSource => summary
            .source
            .mac
            .as_ref()
            .map(|value| Value::Text(value.to_string())),
        FieldId::EthernetDestination => summary
            .destination
            .mac
            .as_ref()
            .map(|value| Value::Text(value.to_string())),
        FieldId::EthernetType => packet
            .bytes
            .get(12..14)
            .map(be_u16)
            .map(|value| Value::Integer(u64::from(value))),
        FieldId::VlanId => summary
            .vlan_id
            .map(|value| Value::Integer(u64::from(value))),
        FieldId::ArpOpcode if layout.is_some_and(|layout| layout.ethertype == 0x0806) => layout
            .and_then(|layout| {
                packet
                    .bytes
                    .get(layout.network_offset + 6..layout.network_offset + 8)
            })
            .map(be_u16)
            .map(|value| Value::Integer(u64::from(value))),
        FieldId::IpSource => summary.source.ip.map(Value::IpAddress),
        FieldId::IpDestination => summary.destination.ip.map(Value::IpAddress),
        FieldId::Ipv6Source => summary.source.ip.and_then(|address| {
            matches!(address, IpAddr::V6(_)).then_some(Value::IpAddress(address))
        }),
        FieldId::Ipv6Destination => summary.destination.ip.and_then(|address| {
            matches!(address, IpAddr::V6(_)).then_some(Value::IpAddress(address))
        }),
        FieldId::IcmpType => layout
            .filter(|layout| matches!(layout.ip_protocol, Some(1 | 58)))
            .and_then(|layout| {
                packet
                    .bytes
                    .get(..layout.network_end)?
                    .get(layout.transport_offset)
            })
            .map(|value| Value::Integer(u64::from(*value))),
        FieldId::IcmpCode => layout
            .filter(|layout| matches!(layout.ip_protocol, Some(1 | 58)))
            .and_then(|layout| {
                packet
                    .bytes
                    .get(..layout.network_end)?
                    .get(layout.transport_offset + 1)
            })
            .map(|value| Value::Integer(u64::from(*value))),
        FieldId::TcpSourcePort if summary.tcp_flags.is_some() => summary
            .src_port
            .map(|value| Value::Integer(u64::from(value))),
        FieldId::TcpDestinationPort if summary.tcp_flags.is_some() => summary
            .dst_port
            .map(|value| Value::Integer(u64::from(value))),
        FieldId::TcpSyn => summary.tcp_flags.map(|flags| Value::Boolean(flags.syn)),
        FieldId::TcpAck => summary.tcp_flags.map(|flags| Value::Boolean(flags.ack)),
        FieldId::TcpRst => summary.tcp_flags.map(|flags| Value::Boolean(flags.rst)),
        FieldId::UdpSourcePort if summary.tcp_flags.is_none() => summary
            .src_port
            .map(|value| Value::Integer(u64::from(value))),
        FieldId::UdpDestinationPort if summary.tcp_flags.is_none() => summary
            .dst_port
            .map(|value| Value::Integer(u64::from(value))),
        FieldId::DnsQueryName if summary.protocol == ProtocolId::Dns => {
            dns_question(packet).map(|question| Value::Text(question.name))
        }
        FieldId::DnsQueryType if summary.protocol == ProtocolId::Dns => {
            dns_question(packet).map(|question| Value::Integer(u64::from(question.query_type)))
        }
        FieldId::DhcpMessageType if summary.protocol == ProtocolId::Dhcp => {
            dhcp_message_type(packet).map(|value| Value::Integer(u64::from(value)))
        }
        FieldId::GreProtocolType if summary.protocol == ProtocolId::Gre => layout
            .and_then(|layout| {
                packet
                    .bytes
                    .get(..layout.network_end)?
                    .get(layout.transport_offset + 2..layout.transport_offset + 4)
            })
            .map(be_u16)
            .map(|value| Value::Integer(u64::from(value))),
        FieldId::VxlanVni if summary.protocol == ProtocolId::Vxlan => layout
            .and_then(|layout| {
                let offset = layout.udp_payload_offset?;
                packet
                    .bytes
                    .get(..layout.payload_end)?
                    .get(offset + 4..offset + 7)
            })
            .map(|bytes| {
                Value::Integer(
                    (u64::from(bytes[0]) << 16) | (u64::from(bytes[1]) << 8) | u64::from(bytes[2]),
                )
            }),
        _ => None,
    }
}

struct DnsQuestion {
    name: String,
    query_type: u16,
}

fn dns_question(packet: &PacketRecord) -> Option<DnsQuestion> {
    let layout = packet_layout(&packet.bytes)?;
    let offset = layout.udp_payload_offset?;
    let bytes = packet.bytes.get(..layout.payload_end)?;
    if be_u16(bytes.get(offset + 4..offset + 6)?) == 0 {
        return None;
    }
    bytes.get(offset..offset + 12)?;
    let mut cursor = offset + 12;
    let mut labels = Vec::new();
    for _ in 0..128 {
        let length = usize::from(*bytes.get(cursor)?);
        cursor += 1;
        if length == 0 {
            let question = bytes.get(cursor..cursor + 4)?;
            let query_type = be_u16(question);
            return Some(DnsQuestion {
                name: labels.join("."),
                query_type,
            });
        }
        if length > 63 || cursor - (offset + 12) + length >= 255 {
            return None;
        }
        labels.push(String::from_utf8_lossy(bytes.get(cursor..cursor + length)?).into_owned());
        cursor += length;
    }
    None
}

fn dhcp_message_type(packet: &PacketRecord) -> Option<u8> {
    let layout = packet_layout(&packet.bytes)?;
    let payload = layout.udp_payload_offset?;
    let offset = payload.checked_add(240)?;
    let bytes = packet.bytes.get(..layout.payload_end)?;
    if bytes.get(payload + 236..offset)? != [99, 130, 83, 99] {
        return None;
    }
    let mut cursor = offset;
    while cursor < bytes.len() {
        let option = *bytes.get(cursor)?;
        cursor += 1;
        match option {
            0 => continue,
            255 => return None,
            _ => {
                let length = usize::from(*bytes.get(cursor)?);
                cursor += 1;
                let value = bytes.get(cursor..cursor.checked_add(length)?)?;
                if option == 53 && length == 1 {
                    return value.first().copied();
                }
                cursor += length;
            }
        }
    }
    None
}

fn be_u16(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

fn compare(actual: &Value, operator: CompareOp, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::Integer(left), Value::Integer(right)) => order(*left, operator, *right),
        (Value::Boolean(left), Value::Boolean(right)) => equality(left == right, operator),
        (Value::IpAddress(left), Value::IpAddress(right)) => equality(left == right, operator),
        (Value::Text(left), Value::Text(right)) => match operator {
            CompareOp::Contains => left
                .to_ascii_lowercase()
                .contains(&right.to_ascii_lowercase()),
            CompareOp::Eq => left.eq_ignore_ascii_case(right),
            CompareOp::NotEq => !left.eq_ignore_ascii_case(right),
            _ => false,
        },
        _ => false,
    }
}
fn equality(equal: bool, operator: CompareOp) -> bool {
    match operator {
        CompareOp::Eq => equal,
        CompareOp::NotEq => !equal,
        _ => false,
    }
}
fn order(left: u64, operator: CompareOp, right: u64) -> bool {
    match operator {
        CompareOp::Eq => left == right,
        CompareOp::NotEq => left != right,
        CompareOp::Greater => left > right,
        CompareOp::GreaterEq => left >= right,
        CompareOp::Less => left < right,
        CompareOp::LessEq => left <= right,
        CompareOp::Contains => false,
    }
}
