#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use nexray_core::{CancellationToken, PacketId};
use nexray_file::{CaptureReader, write_pcapng};
use nexray_packet::decode_packet;

const MAX_INPUT: usize = 4 << 20;
const MAX_PACKETS: usize = 4_096;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    if let Ok(reader) = CaptureReader::new(Cursor::new(data)) {
        let mut reader = reader;
        let cancellation = CancellationToken::default();
        for index in 0..MAX_PACKETS {
            let Ok(Some(ingress)) = reader.next_packet_cancellable(&cancellation) else {
                break;
            };
            let mut packet = decode_packet(
                PacketId(index as u64),
                ingress.timestamp,
                ingress.original_len,
                ingress.bytes,
            );
            packet.source_interface = ingress.source_interface;
            packet.source_timestamp_resolution = ingress.source_timestamp_resolution;
            packet.pcapng = ingress.pcapng;
            // Isolate one packet so aggregate interface limits cannot reject the export.
            let mut encoded = Vec::new();
            write_pcapng(&mut encoded, [packet.clone()]).expect("valid ingress should export");
            let mut output = CaptureReader::new(Cursor::new(encoded)).expect("output header");
            let decoded = output
                .next_packet()
                .expect("output packet")
                .expect("one packet");
            assert_eq!(decoded.bytes, packet.bytes);
            assert_eq!(decoded.original_len, packet.original_len);
            assert_eq!(decoded.timestamp, packet.timestamp);
            assert_eq!(
                decoded.source_timestamp_resolution,
                packet.source_timestamp_resolution
            );
            if packet.pcapng.is_some() {
                assert_eq!(decoded.pcapng, packet.pcapng);
            }
            assert!(output.next_packet().expect("end of output").is_none());
        }
    }
});
