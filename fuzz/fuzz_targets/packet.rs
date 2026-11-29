#![no_main]

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use nexray_core::{CaptureTimestamp, PacketId};
use nexray_packet::{decode_details, decode_packet, verify_checksums};

const MAX_INPUT: usize = 1 << 20;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    let record = decode_packet(
        PacketId(1),
        CaptureTimestamp::UNIX_EPOCH,
        u32::try_from(data.len()).unwrap_or(u32::MAX),
        Bytes::copy_from_slice(data),
    );
    let _ = nexray_packet::layout::packet_layout(data);
    static FILTERS: std::sync::LazyLock<Vec<nexray_filter::CompiledFilter>> =
        std::sync::LazyLock::new(|| {
            [
                "dns.qname == \"example\"",
                "dns.qtype == 1",
                "dhcp.type == 1",
                "vxlan.vni == 1",
                "icmp.type == 1",
                "gre.protocol == 2048",
            ]
            .into_iter()
            .map(|source| nexray_filter::compile(source).expect("valid built-in filter"))
            .collect()
        });
    for filter in FILTERS.iter() {
        let _ = filter.matches(&record);
    }
    let _ = decode_details(&record);
    let _ = verify_checksums(&record);
});
