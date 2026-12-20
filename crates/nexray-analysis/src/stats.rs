//! Incremental capture statistics and chart snapshots.

use nexray_core::{PacketRecord, ProtocolId};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

/// Limits on independently tracked analysis keys.
pub const MAX_TRACKED_ENDPOINTS: usize = 65_536;
pub const MAX_TIME_BUCKETS: usize = 4_096;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum PacketSizeBucket {
    UpTo63,
    From64To127,
    From128To255,
    From256To511,
    From512To1023,
    From1024To1517,
    From1518,
}

impl PacketSizeBucket {
    pub const ALL: [Self; 7] = [
        Self::UpTo63,
        Self::From64To127,
        Self::From128To255,
        Self::From256To511,
        Self::From512To1023,
        Self::From1024To1517,
        Self::From1518,
    ];

    pub const fn for_length(length: u32) -> Self {
        match length {
            0..=63 => Self::UpTo63,
            64..=127 => Self::From64To127,
            128..=255 => Self::From128To255,
            256..=511 => Self::From256To511,
            512..=1023 => Self::From512To1023,
            1024..=1517 => Self::From1024To1517,
            _ => Self::From1518,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::UpTo63 => "0–63 B",
            Self::From64To127 => "64–127 B",
            Self::From128To255 => "128–255 B",
            Self::From256To511 => "256–511 B",
            Self::From512To1023 => "512–1023 B",
            Self::From1024To1517 => "1024–1517 B",
            Self::From1518 => "1518+ B",
        }
    }

    const fn index(self) -> usize {
        self as usize
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TimeBucket {
    pub start_unix_nanos: i128,
    pub packets: u64,
    pub bytes: u64,
}

#[derive(Clone, Debug, Default)]
pub struct StatisticsSnapshot {
    pub omitted_endpoint_observations: u64,
    pub total_packets: u64,
    pub total_bytes: u64,
    pub protocols: Arc<[(ProtocolId, u64)]>,
    pub timeline: Arc<[TimeBucket]>,
    pub endpoints: Arc<[(IpAddr, u64)]>,
    pub packet_sizes: Arc<[(PacketSizeBucket, u64)]>,
}

#[derive(Debug)]
pub struct StatisticsAggregator {
    bucket_width_nanos: i128,
    omitted_endpoint_observations: u64,
    total_packets: u64,
    total_bytes: u64,
    protocols: HashMap<ProtocolId, u64>,
    timeline: BTreeMap<i128, TimeBucket>,
    endpoints: HashMap<IpAddr, u64>,
    packet_sizes: [u64; PacketSizeBucket::ALL.len()],
}

impl StatisticsAggregator {
    pub fn new(bucket_width_nanos: i128) -> Option<Self> {
        (bucket_width_nanos > 0).then(|| Self {
            bucket_width_nanos,
            omitted_endpoint_observations: 0,
            total_packets: 0,
            total_bytes: 0,
            protocols: HashMap::new(),
            timeline: BTreeMap::new(),
            endpoints: HashMap::new(),
            packet_sizes: [0; PacketSizeBucket::ALL.len()],
        })
    }
    pub fn observe(&mut self, packet: &PacketRecord) {
        self.total_packets = self.total_packets.saturating_add(1);
        self.total_bytes = self
            .total_bytes
            .saturating_add(u64::from(packet.original_len));
        let size_bucket = PacketSizeBucket::for_length(packet.original_len);
        self.packet_sizes[size_bucket.index()] =
            self.packet_sizes[size_bucket.index()].saturating_add(1);
        *self.protocols.entry(packet.summary.protocol).or_default() = self
            .protocols
            .get(&packet.summary.protocol)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        let start = packet
            .timestamp
            .unix_nanos
            .div_euclid(self.bucket_width_nanos)
            .saturating_mul(self.bucket_width_nanos);
        let bucket = self.timeline.entry(start).or_insert(TimeBucket {
            start_unix_nanos: start,
            ..TimeBucket::default()
        });
        bucket.packets = bucket.packets.saturating_add(1);
        bucket.bytes = bucket.bytes.saturating_add(u64::from(packet.original_len));
        self.compact_timeline();
        for address in [packet.summary.source.ip, packet.summary.destination.ip]
            .into_iter()
            .flatten()
        {
            if self.endpoints.len() >= MAX_TRACKED_ENDPOINTS
                && !self.endpoints.contains_key(&address)
            {
                self.omitted_endpoint_observations =
                    self.omitted_endpoint_observations.saturating_add(1);
                continue;
            }
            let count = self.endpoints.entry(address).or_default();
            *count = count.saturating_add(1);
        }
    }
    fn compact_timeline(&mut self) {
        while self.timeline.len() > MAX_TIME_BUCKETS {
            self.bucket_width_nanos = self.bucket_width_nanos.saturating_mul(2);
            let mut compacted = BTreeMap::<i128, TimeBucket>::new();
            for bucket in std::mem::take(&mut self.timeline).into_values() {
                let start = bucket
                    .start_unix_nanos
                    .div_euclid(self.bucket_width_nanos)
                    .saturating_mul(self.bucket_width_nanos);
                let combined = compacted.entry(start).or_insert(TimeBucket {
                    start_unix_nanos: start,
                    ..TimeBucket::default()
                });
                combined.packets = combined.packets.saturating_add(bucket.packets);
                combined.bytes = combined.bytes.saturating_add(bucket.bytes);
            }
            self.timeline = compacted;
        }
    }
    pub fn snapshot(&self) -> StatisticsSnapshot {
        let mut protocols = self
            .protocols
            .iter()
            .map(|(protocol, count)| (*protocol, *count))
            .collect::<Vec<_>>();
        protocols.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
        let mut endpoints = self
            .endpoints
            .iter()
            .map(|(address, count)| (*address, *count))
            .collect::<Vec<_>>();
        endpoints.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
        StatisticsSnapshot {
            omitted_endpoint_observations: self.omitted_endpoint_observations,
            total_packets: self.total_packets,
            total_bytes: self.total_bytes,
            protocols: Arc::from(protocols),
            timeline: Arc::from(self.timeline.values().copied().collect::<Vec<_>>()),
            endpoints: Arc::from(endpoints),
            packet_sizes: Arc::from(
                PacketSizeBucket::ALL
                    .into_iter()
                    .zip(self.packet_sizes)
                    .collect::<Vec<_>>(),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use nexray_core::{
        CaptureTimestamp, EndpointSummary, PacketId, PacketParseStatus, PacketSummary,
    };
    use std::sync::Arc;
    #[test]
    fn timeline_compaction_preserves_totals_and_handles_extreme_timestamps() {
        let mut stats = StatisticsAggregator::new(1).expect("width");
        let mut packet = PacketRecord {
            id: PacketId(1),
            source_interface: None,
            source_timestamp_resolution: None,
            pcapng: None,
            timestamp: CaptureTimestamp::UNIX_EPOCH,
            original_len: 1,
            captured_len: 1,
            bytes: Bytes::from_static(&[0]),
            summary: PacketSummary::default(),
            parse_status: PacketParseStatus::Unsupported,
        };
        for timestamp in (0..10_000).map(i128::from).chain([i128::MIN, i128::MAX]) {
            packet.timestamp.unix_nanos = timestamp;
            stats.observe(&packet);
            assert!(stats.timeline.len() <= MAX_TIME_BUCKETS);
        }
        let snapshot = stats.snapshot();
        assert_eq!(snapshot.total_packets, 10_002);
        assert_eq!(
            snapshot
                .timeline
                .iter()
                .map(|bucket| bucket.packets)
                .sum::<u64>(),
            10_002
        );
        for address in 0..=MAX_TRACKED_ENDPOINTS {
            packet.summary.source.ip = Some(std::net::Ipv4Addr::from(address as u32).into());
            stats.observe(&packet);
        }
        assert_eq!(stats.endpoints.len(), MAX_TRACKED_ENDPOINTS);
        assert_eq!(stats.omitted_endpoint_observations, 1);
    }

    #[test]
    fn aggregation_is_incremental() {
        let mut stats = StatisticsAggregator::new(1_000_000_000).expect("valid width");
        let packet = PacketRecord {
            id: PacketId(1),
            source_interface: None,
            source_timestamp_resolution: None,
            pcapng: None,
            timestamp: CaptureTimestamp {
                unix_nanos: 1_200_000_000,
            },
            original_len: 64,
            captured_len: 64,
            bytes: Bytes::new(),
            summary: PacketSummary {
                protocol: ProtocolId::Udp,
                source: EndpointSummary {
                    mac: None,
                    ip: Some("192.0.2.1".parse().expect("IP")),
                },
                destination: EndpointSummary::default(),
                info: Arc::from("UDP"),
                vlan_id: None,
                ip_protocol: Some(17),
                src_port: Some(1),
                dst_port: Some(2),
                tcp_flags: None,
                tcp_sequence: None,
                tcp_acknowledgment: None,
            },
            parse_status: PacketParseStatus::Parsed,
        };
        stats.observe(&packet);
        stats.observe(&packet);
        let snapshot = stats.snapshot();
        assert_eq!((snapshot.total_packets, snapshot.total_bytes), (2, 128));
        assert_eq!(snapshot.timeline[0].packets, 2);
        assert_eq!(
            snapshot
                .packet_sizes
                .iter()
                .find(|(bucket, _)| *bucket == PacketSizeBucket::From64To127)
                .map(|(_, count)| *count),
            Some(2)
        );
    }

    #[test]
    fn packet_size_buckets_cover_boundaries_without_gaps() {
        let cases = [
            (0, PacketSizeBucket::UpTo63),
            (63, PacketSizeBucket::UpTo63),
            (64, PacketSizeBucket::From64To127),
            (127, PacketSizeBucket::From64To127),
            (128, PacketSizeBucket::From128To255),
            (1517, PacketSizeBucket::From1024To1517),
            (1518, PacketSizeBucket::From1518),
            (u32::MAX, PacketSizeBucket::From1518),
        ];
        for (length, expected) in cases {
            assert_eq!(PacketSizeBucket::for_length(length), expected);
        }
    }
}
