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
            let _ = write_pcapng(std::io::sink(), [packet]);
        }
    }
});
