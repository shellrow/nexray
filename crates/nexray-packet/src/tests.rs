use bytes::Bytes;
use std::cell::Cell;
use std::sync::Arc;

use crate::layout;
use nexray_core::{
    ByteRange, CaptureTimestamp, PacketDetailNode, PacketId, PacketParseStatus, ProtocolId,
};

use super::details::{append_dns_details, dns_name};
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
                    let mut frame = ip_frame(ipv6, extension, if tcp { 6 } else { 17 }, &transport);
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
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00, 0x45, 0, 0, 40, 0, 1, 0x40, 0, 64, 6, 0,
        0, 192, 168, 1, 1, 192, 168, 1, 2, 0x01, 0xbb, 0xcb, 0xb0, 0, 0, 0, 1, 0, 0, 0, 0, 0x50,
        0x02, 0x20, 0, 0, 0, 0, 0,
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
