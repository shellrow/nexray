//! Isolated resident-memory regression checks for retained packets and churn.

use bytes::Bytes;
use nexray_analysis::flow::FlowAggregator;
use nexray_analysis::stats::StatisticsAggregator;
use nexray_analysis::store::PacketStore;
use nexray_core::{CaptureTimestamp, PacketId, ProtocolId, RetentionPolicy};
use nexray_packet::decode_packet;
use std::error::Error;
use std::hint::black_box;

fn resident_bytes() -> Result<usize, Box<dyn Error>> {
    memory_stats::memory_stats()
        .map(|stats| stats.physical_mem)
        .ok_or_else(|| "resident memory measurement is unavailable".into())
}

fn main() -> Result<(), Box<dyn Error>> {
    let scenario = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "small".to_owned());
    let (payload, count, cycles) = match scenario.as_str() {
        "small" => (64, 100_000, 1),
        "large" => (1_500, 100_000, 1),
        "empty" => (0, 100_000, 1),
        "churn" | "analysis" => (64, 100_000, 12),
        _ => return Err("expected small, large, empty, churn, or analysis".into()),
    };
    let baseline = resident_bytes()?;
    let store = PacketStore::new(RetentionPolicy::MaxPackets(count));
    let mut warm = baseline;
    let mut peak = baseline;
    let start = std::time::Instant::now();
    let mut flows = FlowAggregator::new();
    let mut statistics = StatisticsAggregator::new(1).ok_or("invalid bucket width")?;
    for cycle in 0..cycles {
        for index in 0..count {
            // Each packet owns its allocation, unlike Bytes::from_static fixtures.
            let bytes = Bytes::from(vec![0x5a; payload]);
            let mut packet = decode_packet(
                PacketId(cycle * count + index + 1),
                CaptureTimestamp::UNIX_EPOCH,
                payload as u32,
                bytes,
            );
            if scenario == "analysis" {
                packet.summary.protocol = ProtocolId::Udp;
                packet.summary.source.ip =
                    Some(std::net::Ipv4Addr::from(packet.id.0 as u32).into());
                packet.summary.destination.ip = Some(std::net::Ipv4Addr::new(192, 0, 2, 1).into());
                packet.timestamp.unix_nanos = i128::from(packet.id.0);
                flows.observe(&packet);
                statistics.observe(&packet);
            }
            store.append(packet);
        }
        black_box(store.metadata());
        let rss = resident_bytes()?;
        peak = peak.max(rss);
        if cycle == 1 {
            warm = rss;
        }
    }
    let delta = peak.saturating_sub(baseline);
    let bytes_per_packet = delta / count as usize;
    let churn_growth = peak.saturating_sub(warm);
    println!(
        "scenario={scenario} packets={count} cycles={cycles} payload_bytes={payload} baseline_rss={baseline} peak_rss={peak} rss_delta={delta} bytes_per_packet={bytes_per_packet} churn_growth={churn_growth} elapsed_ms={}",
        start.elapsed().as_millis()
    );
    // Include allocator granularity and the process runtime. This intentionally
    // catches order-of-magnitude regressions, not OS-specific allocator noise.
    if delta > (payload + 1_536) * count as usize + 16 * 1024 * 1024 {
        return Err("retained-memory regression budget exceeded".into());
    }
    if cycles > 1 && churn_growth > 32 * 1024 * 1024 {
        return Err("bounded retention did not reach a memory plateau".into());
    }
    assert_eq!(store.len(), count as usize);
    Ok(())
}
