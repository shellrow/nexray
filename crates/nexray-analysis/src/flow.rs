//! Bidirectional conversation and endpoint aggregation.

use nexray_core::{CaptureTimestamp, FlowId, PacketRecord, ProtocolId, TcpFlagsSummary};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;

/// Maximum independently tracked conversations per analysis.
pub const MAX_TRACKED_FLOWS: usize = 65_536;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum TransportProtocol {
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
    Other(u8),
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct SocketEndpoint {
    pub address: IpAddr,
    pub port: u16,
}

impl fmt::Display for SocketEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.address {
            IpAddr::V4(address) => write!(formatter, "{address}:{}", self.port),
            IpAddr::V6(address) => write!(formatter, "[{address}]:{}", self.port),
        }
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub struct FlowKey {
    pub transport: TransportProtocol,
    pub endpoint_a: SocketEndpoint,
    pub endpoint_b: SocketEndpoint,
}

impl FlowKey {
    pub fn canonical(
        transport: TransportProtocol,
        source: SocketEndpoint,
        destination: SocketEndpoint,
    ) -> (Self, Direction) {
        if source <= destination {
            (
                Self {
                    transport,
                    endpoint_a: source,
                    endpoint_b: destination,
                },
                Direction::AtoB,
            )
        } else {
            (
                Self {
                    transport,
                    endpoint_a: destination,
                    endpoint_b: source,
                },
                Direction::BtoA,
            )
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Direction {
    AtoB,
    BtoA,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TcpSequenceSummary {
    pub first_sequence: Option<u32>,
    pub last_sequence: Option<u32>,
    pub first_acknowledgment: Option<u32>,
    pub last_acknowledgment: Option<u32>,
}

impl TcpSequenceSummary {
    fn observe(&mut self, sequence: Option<u32>, acknowledgment: Option<u32>) {
        if let Some(sequence) = sequence {
            self.first_sequence.get_or_insert(sequence);
            self.last_sequence = Some(sequence);
        }
        if let Some(acknowledgment) = acknowledgment {
            self.first_acknowledgment.get_or_insert(acknowledgment);
            self.last_acknowledgment = Some(acknowledgment);
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct PendingHandshake {
    initiator: Direction,
    syn_at: CaptureTimestamp,
    syn_sequence: u32,
    syn_ack_at: Option<CaptureTimestamp>,
    syn_ack_sequence: Option<u32>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TcpFlowState {
    pub syn_count: u64,
    pub syn_ack_count: u64,
    pub fin_count: u64,
    pub rst_count: u64,
    pub direction_ab: TcpSequenceSummary,
    pub direction_ba: TcpSequenceSummary,
    pub handshake_duration_nanos: Option<i128>,
    #[serde(skip)]
    pending_handshake: Option<PendingHandshake>,
}

impl TcpFlowState {
    fn observe(
        &mut self,
        flags: TcpFlagsSummary,
        direction: Direction,
        timestamp: CaptureTimestamp,
        sequence: Option<u32>,
        acknowledgment: Option<u32>,
    ) {
        self.syn_count += u64::from(flags.syn);
        self.syn_ack_count += u64::from(flags.syn && flags.ack);
        self.fin_count += u64::from(flags.fin);
        self.rst_count += u64::from(flags.rst);

        // The acknowledgment field is meaningful only when ACK is set.
        let acknowledgment = acknowledgment.filter(|_| flags.ack);
        match direction {
            Direction::AtoB => self.direction_ab.observe(sequence, acknowledgment),
            Direction::BtoA => self.direction_ba.observe(sequence, acknowledgment),
        }

        if flags.rst {
            self.pending_handshake = None;
            return;
        }
        if self.handshake_duration_nanos.is_some() {
            return;
        }

        if flags.syn && !flags.ack {
            if let Some(sequence) = sequence {
                let should_replace = self.pending_handshake.is_none_or(|pending| {
                    pending.initiator != direction || pending.syn_sequence != sequence
                });
                if should_replace {
                    self.pending_handshake = Some(PendingHandshake {
                        initiator: direction,
                        syn_at: timestamp,
                        syn_sequence: sequence,
                        syn_ack_at: None,
                        syn_ack_sequence: None,
                    });
                }
            }
            return;
        }

        let Some(pending) = self.pending_handshake.as_mut() else {
            return;
        };
        if flags.syn
            && flags.ack
            && direction != pending.initiator
            && timestamp >= pending.syn_at
            && acknowledgment == Some(pending.syn_sequence.wrapping_add(1))
        {
            pending.syn_ack_at = Some(timestamp);
            pending.syn_ack_sequence = sequence;
            return;
        }
        if flags.ack && !flags.syn && direction == pending.initiator {
            let (Some(syn_ack_at), Some(syn_ack_sequence)) =
                (pending.syn_ack_at, pending.syn_ack_sequence)
            else {
                return;
            };
            if timestamp >= syn_ack_at
                && sequence == Some(pending.syn_sequence.wrapping_add(1))
                && acknowledgment == Some(syn_ack_sequence.wrapping_add(1))
            {
                self.handshake_duration_nanos =
                    timestamp.unix_nanos.checked_sub(pending.syn_at.unix_nanos);
                self.pending_handshake = None;
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FlowRecord {
    pub id: FlowId,
    pub key: FlowKey,
    pub first_seen: CaptureTimestamp,
    pub last_seen: CaptureTimestamp,
    pub packets_ab: u64,
    pub packets_ba: u64,
    pub bytes_ab: u64,
    pub bytes_ba: u64,
    pub tcp: Option<TcpFlowState>,
}

impl FlowRecord {
    pub fn total_packets(&self) -> u64 {
        self.packets_ab.saturating_add(self.packets_ba)
    }
    pub fn total_bytes(&self) -> u64 {
        self.bytes_ab.saturating_add(self.bytes_ba)
    }
}

#[derive(Debug)]
pub struct FlowAggregator {
    flows: HashMap<FlowKey, FlowRecord>,
    next_id: u64,
    omitted_packets: u64,
}

impl Default for FlowAggregator {
    fn default() -> Self {
        Self::new()
    }
}

impl FlowAggregator {
    pub fn new() -> Self {
        Self {
            flows: HashMap::new(),
            next_id: 1,
            omitted_packets: 0,
        }
    }
    pub fn observe(&mut self, packet: &PacketRecord) -> Option<FlowId> {
        let (key, direction) = flow_key(packet)?;
        let id = if let Some(record) = self.flows.get_mut(&key) {
            update(record, packet, direction);
            record.id
        } else {
            if self.flows.len() >= MAX_TRACKED_FLOWS {
                self.omitted_packets = self.omitted_packets.saturating_add(1);
                return None;
            }
            let id = FlowId(self.next_id);
            self.next_id = self.next_id.saturating_add(1);
            let mut record = FlowRecord {
                id,
                key: key.clone(),
                first_seen: packet.timestamp,
                last_seen: packet.timestamp,
                packets_ab: 0,
                packets_ba: 0,
                bytes_ab: 0,
                bytes_ba: 0,
                tcp: packet.summary.tcp_flags.map(|_| TcpFlowState::default()),
            };
            update(&mut record, packet, direction);
            self.flows.insert(key, record);
            id
        };
        Some(id)
    }
    /// Packets whose new conversation could not be tracked within the budget.
    pub fn omitted_packets(&self) -> u64 {
        self.omitted_packets
    }
    pub fn get(&self, id: FlowId) -> Option<&FlowRecord> {
        self.flows.values().find(|record| record.id == id)
    }
    pub fn snapshot(&self) -> Vec<FlowRecord> {
        let mut result = self.flows.values().cloned().collect::<Vec<_>>();
        result.sort_by_key(|record| record.id);
        result
    }
    pub fn len(&self) -> usize {
        self.flows.len()
    }
    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }
}

fn flow_key(packet: &PacketRecord) -> Option<(FlowKey, Direction)> {
    let source = SocketEndpoint {
        address: packet.summary.source.ip?,
        port: packet.summary.src_port.unwrap_or(0),
    };
    let destination = SocketEndpoint {
        address: packet.summary.destination.ip?,
        port: packet.summary.dst_port.unwrap_or(0),
    };
    let transport = match packet.summary.protocol {
        ProtocolId::Tcp => TransportProtocol::Tcp,
        ProtocolId::Udp | ProtocolId::Dns | ProtocolId::Dhcp | ProtocolId::Vxlan => {
            TransportProtocol::Udp
        }
        ProtocolId::Icmp => TransportProtocol::Icmp,
        ProtocolId::Icmpv6 | ProtocolId::Ndp => TransportProtocol::Icmpv6,
        _ => TransportProtocol::Other(packet.summary.ip_protocol?),
    };
    Some(FlowKey::canonical(transport, source, destination))
}

fn update(record: &mut FlowRecord, packet: &PacketRecord, direction: Direction) {
    record.first_seen = record.first_seen.min(packet.timestamp);
    record.last_seen = record.last_seen.max(packet.timestamp);
    let length = u64::from(packet.original_len);
    match direction {
        Direction::AtoB => {
            record.packets_ab = record.packets_ab.saturating_add(1);
            record.bytes_ab = record.bytes_ab.saturating_add(length);
        }
        Direction::BtoA => {
            record.packets_ba = record.packets_ba.saturating_add(1);
            record.bytes_ba = record.bytes_ba.saturating_add(length);
        }
    }
    if let (Some(state), Some(flags)) = (&mut record.tcp, packet.summary.tcp_flags) {
        state.observe(
            flags,
            direction,
            packet.timestamp,
            packet.summary.tcp_sequence,
            packet.summary.tcp_acknowledgment,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use nexray_core::{EndpointSummary, PacketId, PacketParseStatus, PacketSummary};
    use std::sync::Arc;

    #[test]
    fn sequence_summary_ignores_acknowledgments_without_the_ack_flag() {
        let mut state = TcpFlowState::default();
        for (flags, sequence, acknowledgment) in [
            (
                TcpFlagsSummary {
                    syn: true,
                    ..Default::default()
                },
                100,
                1234,
            ),
            (
                TcpFlagsSummary {
                    ack: true,
                    ..Default::default()
                },
                101,
                501,
            ),
            (
                TcpFlagsSummary {
                    rst: true,
                    ..Default::default()
                },
                102,
                9999,
            ),
        ] {
            state.observe(
                flags,
                Direction::AtoB,
                CaptureTimestamp::UNIX_EPOCH,
                Some(sequence),
                Some(acknowledgment),
            );
        }
        assert_eq!(state.direction_ab.first_acknowledgment, Some(501));
        assert_eq!(state.direction_ab.last_acknowledgment, Some(501));
        assert_eq!(state.direction_ab.last_sequence, Some(102));
    }
    fn packet(
        source: &str,
        source_port: u16,
        destination: &str,
        destination_port: u16,
        tcp: (i128, TcpFlagsSummary, u32, u32),
    ) -> PacketRecord {
        let (timestamp_nanos, flags, sequence, acknowledgment) = tcp;
        PacketRecord {
            id: PacketId(1),
            source_interface: None,
            source_timestamp_resolution: None,
            pcapng: None,
            timestamp: CaptureTimestamp {
                unix_nanos: timestamp_nanos,
            },
            original_len: 100,
            captured_len: 100,
            bytes: Bytes::new(),
            summary: PacketSummary {
                protocol: ProtocolId::Tcp,
                source: EndpointSummary {
                    mac: None,
                    ip: Some(source.parse().expect("IP")),
                },
                destination: EndpointSummary {
                    mac: None,
                    ip: Some(destination.parse().expect("IP")),
                },
                info: Arc::from("TCP"),
                vlan_id: None,
                ip_protocol: Some(6),
                src_port: Some(source_port),
                dst_port: Some(destination_port),
                tcp_flags: Some(flags),
                tcp_sequence: Some(sequence),
                tcp_acknowledgment: Some(acknowledgment),
            },
            parse_status: PacketParseStatus::Parsed,
        }
    }

    fn observation(
        timestamp_nanos: i128,
        flags: TcpFlagsSummary,
        sequence: u32,
        acknowledgment: u32,
    ) -> (i128, TcpFlagsSummary, u32, u32) {
        (timestamp_nanos, flags, sequence, acknowledgment)
    }
    #[test]
    fn handshake_rejects_wrong_sequence_and_reset_attempts() {
        let syn = TcpFlagsSummary {
            syn: true,
            ..Default::default()
        };
        let syn_ack = TcpFlagsSummary {
            syn: true,
            ack: true,
            ..Default::default()
        };
        let ack = TcpFlagsSummary {
            ack: true,
            ..Default::default()
        };
        for reset in [false, true] {
            let mut state = TcpFlowState::default();
            state.observe(
                syn,
                Direction::AtoB,
                CaptureTimestamp { unix_nanos: 10 },
                Some(100),
                Some(0),
            );
            state.observe(
                syn_ack,
                Direction::BtoA,
                CaptureTimestamp { unix_nanos: 20 },
                Some(500),
                Some(101),
            );
            if reset {
                state.observe(
                    TcpFlagsSummary {
                        rst: true,
                        ..Default::default()
                    },
                    Direction::BtoA,
                    CaptureTimestamp { unix_nanos: 25 },
                    Some(501),
                    None,
                );
            }
            state.observe(
                ack,
                Direction::AtoB,
                CaptureTimestamp { unix_nanos: 30 },
                Some(if reset { 101 } else { 999 }),
                Some(501),
            );
            assert_eq!(state.handshake_duration_nanos, None);
        }
    }

    #[test]
    fn new_syn_sequence_replaces_an_abandoned_attempt() {
        let mut state = TcpFlowState::default();
        let syn = TcpFlagsSummary {
            syn: true,
            ..Default::default()
        };
        for (time, sequence) in [(10, 100), (20, 200)] {
            state.observe(
                syn,
                Direction::AtoB,
                CaptureTimestamp { unix_nanos: time },
                Some(sequence),
                None,
            );
        }
        state.observe(
            TcpFlagsSummary {
                syn: true,
                ack: true,
                ..Default::default()
            },
            Direction::BtoA,
            CaptureTimestamp { unix_nanos: 30 },
            Some(500),
            Some(201),
        );
        state.observe(
            TcpFlagsSummary {
                ack: true,
                ..Default::default()
            },
            Direction::AtoB,
            CaptureTimestamp { unix_nanos: 40 },
            Some(201),
            Some(501),
        );
        assert_eq!(state.handshake_duration_nanos, Some(20));
    }

    #[test]
    fn conversation_budget_keeps_existing_flows_and_counts_omissions() {
        let mut flows = FlowAggregator::new();
        let mut candidate = packet(
            "192.0.2.1",
            1,
            "192.0.2.2",
            2,
            (0, TcpFlagsSummary::default(), 0, 0),
        );
        for address in 0..=MAX_TRACKED_FLOWS {
            candidate.summary.source.ip = Some(std::net::Ipv4Addr::from(address as u32).into());
            flows.observe(&candidate);
        }
        assert_eq!(flows.len(), MAX_TRACKED_FLOWS);
        assert_eq!(flows.omitted_packets(), 1);
        candidate.summary.source.ip = Some(std::net::Ipv4Addr::from(0).into());
        assert!(flows.observe(&candidate).is_some());
        assert_eq!(flows.omitted_packets(), 1);
    }

    #[test]
    fn reverse_packets_share_a_flow() {
        let mut flows = FlowAggregator::new();
        let first = flows.observe(&packet(
            "192.0.2.1",
            1000,
            "192.0.2.2",
            443,
            observation(
                0,
                TcpFlagsSummary {
                    syn: true,
                    ..Default::default()
                },
                10,
                0,
            ),
        ));
        let second = flows.observe(&packet(
            "192.0.2.2",
            443,
            "192.0.2.1",
            1000,
            observation(
                1,
                TcpFlagsSummary {
                    syn: true,
                    ack: true,
                    ..Default::default()
                },
                20,
                11,
            ),
        ));
        assert_eq!(first, second);
        let flow = flows.get(first.expect("flow")).expect("record");
        assert_eq!((flow.packets_ab, flow.packets_ba), (1, 1));
    }

    #[test]
    fn records_only_a_valid_complete_tcp_handshake() {
        let mut flows = FlowAggregator::new();
        let id = flows
            .observe(&packet(
                "192.0.2.1",
                1000,
                "192.0.2.2",
                443,
                observation(
                    10,
                    TcpFlagsSummary {
                        syn: true,
                        ..Default::default()
                    },
                    100,
                    0,
                ),
            ))
            .expect("flow");
        flows.observe(&packet(
            "192.0.2.2",
            443,
            "192.0.2.1",
            1000,
            observation(
                30,
                TcpFlagsSummary {
                    syn: true,
                    ack: true,
                    ..Default::default()
                },
                500,
                101,
            ),
        ));
        flows.observe(&packet(
            "192.0.2.1",
            1000,
            "192.0.2.2",
            443,
            observation(
                55,
                TcpFlagsSummary {
                    ack: true,
                    ..Default::default()
                },
                101,
                501,
            ),
        ));
        let tcp = flows.get(id).and_then(|flow| flow.tcp).expect("TCP state");
        assert_eq!(tcp.handshake_duration_nanos, Some(45));
        assert_eq!(tcp.direction_ab.first_sequence, Some(100));
        assert_eq!(tcp.direction_ab.last_sequence, Some(101));
        assert_eq!(tcp.direction_ba.first_acknowledgment, Some(101));
    }

    #[test]
    fn does_not_infer_handshake_timing_from_invalid_acknowledgments() {
        let mut flows = FlowAggregator::new();
        let id = flows
            .observe(&packet(
                "192.0.2.1",
                1000,
                "192.0.2.2",
                443,
                observation(
                    10,
                    TcpFlagsSummary {
                        syn: true,
                        ..Default::default()
                    },
                    100,
                    0,
                ),
            ))
            .expect("flow");
        flows.observe(&packet(
            "192.0.2.2",
            443,
            "192.0.2.1",
            1000,
            observation(
                30,
                TcpFlagsSummary {
                    syn: true,
                    ack: true,
                    ..Default::default()
                },
                500,
                999,
            ),
        ));
        flows.observe(&packet(
            "192.0.2.1",
            1000,
            "192.0.2.2",
            443,
            observation(
                55,
                TcpFlagsSummary {
                    ack: true,
                    ..Default::default()
                },
                101,
                501,
            ),
        ));
        assert_eq!(
            flows
                .get(id)
                .and_then(|flow| flow.tcp)
                .and_then(|tcp| tcp.handshake_duration_nanos),
            None
        );
    }

    #[test]
    fn socket_endpoint_display_disambiguates_ipv6_ports() {
        assert_eq!(
            SocketEndpoint {
                address: "2001:db8::1".parse().expect("IPv6"),
                port: 443,
            }
            .to_string(),
            "[2001:db8::1]:443"
        );
    }
}
