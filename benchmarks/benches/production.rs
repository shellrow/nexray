use std::hint::black_box;
use std::io::Cursor;
use std::mem::size_of;

use bytes::Bytes;
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use nexray_analysis::flow::FlowAggregator;
use nexray_analysis::store::PacketStore;
use nexray_core::{CaptureTimestamp, PacketId, PacketRecord, RetentionPolicy};
use nexray_file::{CaptureReader, write_pcap, write_pcapng};
use nexray_filter::compile;
use nexray_packet::{decode_details, decode_packet, decode_summary};
use nexray_ui::extract_packet_table_cells;

const TCP_FRAME: &[u8] = &[
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00, 0x45, 0, 0, 40, 0, 1, 0x40, 0, 64, 6, 0, 0,
    192, 168, 1, 1, 192, 168, 1, 2, 0x01, 0xbb, 0xcb, 0xb0, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02,
    0x20, 0, 0, 0, 0, 0,
];

fn packet(id: u64) -> PacketRecord {
    decode_packet(
        PacketId(id),
        CaptureTimestamp {
            unix_nanos: i128::from(id) * 1_000,
        },
        TCP_FRAME.len() as u32,
        Bytes::from_static(TCP_FRAME),
    )
}

fn packet_decoding(c: &mut Criterion) {
    c.bench_function("summary/tcp", |b| {
        b.iter(|| decode_summary(black_box(TCP_FRAME)))
    });
    c.bench_function("summary/malformed", |b| {
        b.iter(|| decode_summary(black_box(&TCP_FRAME[..13])))
    });
    let record = packet(1);
    c.bench_function("details/tcp", |b| {
        b.iter(|| decode_details(black_box(&record)))
    });

    let dns = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00, 0x45, 0, 0, 57, 0, 1, 0, 0, 64, 17, 0, 0,
        192, 0, 2, 1, 192, 0, 2, 53, 0xc0, 0x00, 0, 53, 0, 37, 0, 0, 0x12, 0x34, 0x01, 0, 0, 1, 0,
        0, 0, 0, 0, 0, 3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c',
        b'o', b'm', 0, 0, 1, 0, 1,
    ];
    c.bench_function("summary/dns", |b| {
        b.iter(|| decode_summary(black_box(&dns)))
    });
}

fn analysis(c: &mut Criterion) {
    let records = (1..=10_000).map(packet).collect::<Vec<_>>();
    let filter = compile("tcp.dst_port == 52144 && tcp.flags.syn").expect("benchmark filter");
    for count in [100_usize, 10_000] {
        let slice = &records[..count];
        let mut group = c.benchmark_group("analysis");
        group.throughput(Throughput::Elements(count as u64));
        group.bench_with_input(BenchmarkId::new("filter", count), slice, |b, packets| {
            b.iter(|| {
                packets
                    .iter()
                    .filter(|packet| filter.matches(packet))
                    .count()
            })
        });
        group.bench_with_input(BenchmarkId::new("flows", count), slice, |b, packets| {
            b.iter(|| {
                let mut flows = FlowAggregator::new();
                for packet in packets.iter() {
                    flows.observe(packet);
                }
                flows.len()
            })
        });
        group.bench_with_input(BenchmarkId::new("table", count), slice, |b, packets| {
            b.iter(|| extract_packet_table_cells(packets))
        });
        group.finish();
    }
}

fn capture_import(c: &mut Criterion) {
    let records = (1..=10_000).map(packet).collect::<Vec<_>>();
    for count in [100_usize, 10_000] {
        for (name, data) in [
            ("pcap", {
                let mut data = Vec::new();
                write_pcap(&mut data, records[..count].iter().cloned()).expect("write pcap");
                data
            }),
            ("pcapng", {
                let mut data = Vec::new();
                write_pcapng(&mut data, records[..count].iter().cloned()).expect("write pcapng");
                data
            }),
        ] {
            let mut group = c.benchmark_group("import");
            group.throughput(Throughput::Bytes(data.len() as u64));
            group.bench_with_input(BenchmarkId::new(name, count), &data, |b, bytes| {
                b.iter(|| {
                    let mut reader =
                        CaptureReader::new(Cursor::new(black_box(bytes))).expect("capture reader");
                    let mut imported = 0_usize;
                    while reader.next_packet().expect("packet record").is_some() {
                        imported += 1;
                    }
                    imported
                })
            });
            group.finish();
        }
    }
}

fn retained_memory(c: &mut Criterion) {
    const MAX_ESTIMATED_BYTES_PER_SMALL_PACKET: usize = 512;
    let estimated = size_of::<PacketRecord>() + TCP_FRAME.len();
    assert!(estimated <= MAX_ESTIMATED_BYTES_PER_SMALL_PACKET);
    c.bench_function("memory/retain-10000-small-packets", |b| {
        b.iter(|| {
            let store = PacketStore::new(RetentionPolicy::MaxPackets(10_000));
            for id in 1..=10_000 {
                store.append(packet(id));
            }
            black_box(store.metadata())
        })
    });
}

criterion_group!(
    benches,
    packet_decoding,
    analysis,
    capture_import,
    retained_memory
);
criterion_main!(benches);
