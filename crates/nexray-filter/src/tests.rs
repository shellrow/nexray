use nexray_core::{CancellationToken, PacketRecord, ProtocolId};

use super::*;
use bytes::Bytes;
use nexray_core::{
    CaptureTimestamp, EndpointSummary, PacketId, PacketParseStatus, PacketSummary, TcpFlagsSummary,
};
use std::sync::Arc;

fn packet() -> PacketRecord {
    PacketRecord {
        id: PacketId(7),
        source_interface: None,
        source_timestamp_resolution: None,
        pcapng: None,
        timestamp: CaptureTimestamp::UNIX_EPOCH,
        original_len: 60,
        captured_len: 60,
        bytes: Bytes::new(),
        summary: PacketSummary {
            protocol: ProtocolId::Tcp,
            source: EndpointSummary {
                mac: None,
                ip: Some("192.0.2.1".parse().expect("IP")),
            },
            destination: EndpointSummary::default(),
            info: Arc::from("443 → 50000 [SYN]"),
            vlan_id: None,
            ip_protocol: Some(6),
            src_port: Some(443),
            dst_port: Some(50_000),
            tcp_flags: Some(TcpFlagsSummary {
                syn: true,
                ..Default::default()
            }),
            tcp_sequence: Some(1),
            tcp_acknowledgment: Some(0),
        },
        parse_status: PacketParseStatus::Parsed,
    }
}

#[test]
fn dns_fields_do_not_read_padding_or_non_initial_fragments() {
    let mut bytes = vec![0_u8; 61];
    bytes[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
    bytes[14] = 0x45;
    bytes[16..18].copy_from_slice(&47_u16.to_be_bytes());
    bytes[23] = 17;
    bytes[34..36].copy_from_slice(&53_u16.to_be_bytes());
    bytes[38..40].copy_from_slice(&27_u16.to_be_bytes());
    bytes[46..48].copy_from_slice(&1_u16.to_be_bytes());
    bytes[54..61].copy_from_slice(&[1, b'a', 0, 0, 1, 0, 1]);
    let mut record = packet();
    record.summary.protocol = ProtocolId::Dns;
    record.bytes = Bytes::from(bytes.clone());
    let query = compile("dns.qname == \"a\"").expect("query");
    assert!(query.matches(&record));
    for (offset, value) in [(38, 8_u16), (16, 28), (20, 1)] {
        let mut malformed = bytes.clone();
        malformed[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
        record.bytes = Bytes::from(malformed);
        assert!(!query.matches(&record), "offset {offset}");
    }
}

#[test]
fn transport_predicates_include_application_protocols() {
    for protocol in [ProtocolId::Dns, ProtocolId::Dhcp, ProtocolId::Vxlan] {
        let mut packet = packet();
        packet.summary.protocol = protocol;
        packet.summary.ip_protocol = Some(17);
        packet.summary.tcp_flags = None;
        assert!(
            compile("udp && udp.src_port == 443")
                .expect("filter")
                .matches(&packet)
        );
        assert!(!compile("tcp").expect("filter").matches(&packet));
        assert!(!compile("protocol == udp").expect("filter").matches(&packet));
    }
    let mut packet = packet();
    packet.summary.protocol = ProtocolId::Ndp;
    packet.summary.ip_protocol = Some(58);
    packet.summary.tcp_flags = None;
    assert!(compile("icmpv6 && ndp").expect("filter").matches(&packet));
}
#[test]
fn rejects_excessive_filter_complexity_before_building_an_ast() {
    for source in [
        format!("{}tcp", "!".repeat(10_000)),
        format!("{}tcp{}", "(".repeat(10_000), ")".repeat(10_000)),
        vec!["tcp"; 10_000].join(" or "),
        " ".repeat(65_537),
    ] {
        assert!(compile(&source).is_err());
    }
    let filter = compile(&format!("{}tcp", "!".repeat(255))).expect("bounded AST");
    let _ = filter.clone();
}

#[test]
fn precedence_and_negation_work() {
    assert!(
        compile("tcp && tcp.src_port == 443 && !tcp.flags.ack")
            .expect("valid filter")
            .matches(&packet())
    );
}
#[test]
fn ip_comparison_works() {
    assert!(
        compile("ip.src == 192.0.2.1")
            .expect("valid filter")
            .matches(&packet())
    );
}

#[test]
fn compressed_ipv6_literals_match() {
    for address in ["::", "::1", "::ffff:192.0.2.1", "2001:db8::1"] {
        let mut packet = packet();
        packet.summary.source.ip = Some(address.parse().expect("IPv6"));
        assert!(
            compile(&format!("ip.src == {address}"))
                .expect("IPv6 filter")
                .matches(&packet)
        );
    }
}

#[test]
fn rejects_unsupported_text_ordering() {
    for operator in [">", ">=", "<", "<="] {
        assert!(compile(&format!("protocol {operator} tcp")).is_err());
        assert!(compile(&format!("frame.len {operator} 60")).is_ok());
    }
    for operator in ["==", "!=", "contains"] {
        assert!(compile(&format!("protocol {operator} tcp")).is_ok());
    }
}

#[test]
fn progressive_scan_observes_cancellation_at_the_final_boundary() {
    let filter = compile("tcp").expect("filter");
    for packets in [vec![], vec![packet()]] {
        let cancellation = CancellationToken::default();
        if packets.is_empty() {
            cancellation.cancel();
        }
        let mut updates = Vec::new();
        scan_progressive(&filter, &packets, &cancellation, 1, |update| {
            cancellation.cancel();
            updates.push(update);
        });
        let last = updates.last().expect("terminal update");
        assert!(last.cancelled);
        assert!(!last.complete);
    }
}
#[test]
fn diagnostics_identify_unknown_field() {
    let error = compile("made.up == 1").expect_err("invalid field");
    assert_eq!((error.0.start, error.0.end), (0, 7));
}
#[test]
fn parenthesized_or_works() {
    assert!(
        compile("udp || (tcp && frame.len >= 60)")
            .expect("valid filter")
            .matches(&packet())
    );
}

#[test]
fn textual_boolean_operators_are_case_insensitive() {
    let filter =
        compile("tcp AND NOT (tcp.dst_port == 80 OR tcp.dst_port == 443)").expect("filter");
    let mut candidate = packet();
    candidate.summary.dst_port = Some(22);
    assert!(filter.matches(&candidate));
}

#[test]
fn progressive_scan_publishes_bounded_deltas_and_final_state() {
    let filter = compile("tcp").expect("filter");
    let packets = (1..=5)
        .map(|id| {
            let mut packet = packet();
            packet.id = PacketId(id);
            packet
        })
        .collect::<Vec<_>>();
    let mut updates = Vec::new();
    let matches = scan_progressive(
        &filter,
        &packets,
        &CancellationToken::default(),
        2,
        |update| updates.push(update),
    );
    assert_eq!(matches.len(), 5);
    assert_eq!(updates.len(), 3);
    assert!(updates.last().is_some_and(|update| update.complete));
    assert_eq!(
        updates
            .iter()
            .map(|update| update.matching_packet_ids.len())
            .sum::<usize>(),
        5
    );
}

#[test]
fn progressive_scan_reports_cancellation_without_a_final_snapshot() {
    let filter = compile("tcp").expect("filter");
    let packets = vec![packet(); 8];
    let cancellation = CancellationToken::default();
    let cancel_after_first = cancellation.clone();
    let mut updates = Vec::new();
    let matches = scan_progressive(&filter, &packets, &cancellation, 2, |update| {
        if updates.is_empty() {
            cancel_after_first.cancel();
        }
        updates.push(update);
    });
    assert_eq!(matches.len(), 2);
    assert!(updates.last().is_some_and(|update| update.cancelled));
    assert!(!updates.last().is_some_and(|update| update.complete));
}

#[test]
fn field_registry_is_unique_and_every_descriptor_compiles() {
    let mut names = std::collections::BTreeSet::new();
    for descriptor in FIELD_REGISTRY {
        assert!(
            names.insert(descriptor.name),
            "duplicate {}",
            descriptor.name
        );
        let source = match descriptor.value_type {
            FieldType::Boolean => format!("{} == true", descriptor.name),
            FieldType::Integer => format!("{} == 0", descriptor.name),
            FieldType::IpAddress => format!("{} == 192.0.2.1", descriptor.name),
            FieldType::Text => format!("{} contains \"test\"", descriptor.name),
        };
        assert!(compile(&source).is_ok(), "{source}");
    }
    assert_eq!(names.len(), FIELD_REGISTRY.len());
}
