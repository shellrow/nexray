use std::collections::HashMap;
use std::fs;

use bytes::Bytes;
use nexray_core::{
    CancellationToken, CaptureFileFormat, CaptureTimestamp, IngressPacket, PacketRecord,
    SessionInterfaceId, TimestampResolution,
};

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
    save_atomic(&path, CaptureFileFormat::PcapNg, [record()]).expect("retry after closing reader");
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
