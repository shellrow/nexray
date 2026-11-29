//! Packet records, timestamps, identifiers, and capture settings shared by Nexray crates.

use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

macro_rules! integer_id {
    ($name:ident) => {
        #[derive(
            Clone,
            Copy,
            Debug,
            Default,
            Eq,
            Hash,
            Ord,
            PartialEq,
            PartialOrd,
            Serialize,
            Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(pub u64);

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }
    };
}

integer_id!(PacketId);
integer_id!(FlowId);
integer_id!(DetailNodeId);
integer_id!(SessionInterfaceId);

/// Stable native interface identifier.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct InterfaceId(pub Arc<str>);

impl fmt::Display for InterfaceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Unique identifier for one capture session.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CaptureSessionId(pub Uuid);

impl CaptureSessionId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for CaptureSessionId {
    fn default() -> Self {
        Self::new()
    }
}

/// Integer timestamp with nanosecond resolution.
#[derive(
    Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize,
)]
pub struct CaptureTimestamp {
    pub unix_nanos: i128,
}

impl CaptureTimestamp {
    pub const UNIX_EPOCH: Self = Self { unix_nanos: 0 };

    pub fn from_unix_parts(seconds: i64, nanos: u32) -> Option<Self> {
        if nanos >= 1_000_000_000 {
            return None;
        }
        Some(Self {
            unix_nanos: i128::from(seconds)
                .checked_mul(1_000_000_000)?
                .checked_add(i128::from(nanos))?,
        })
    }
}

/// Packet protocol identity, independent from presentation strings.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum ProtocolId {
    Ethernet,
    Vlan,
    Arp,
    Ipv4,
    Ipv6,
    Icmp,
    Icmpv6,
    Ndp,
    Tcp,
    Udp,
    Dns,
    Dhcp,
    Gre,
    Vxlan,
    Unknown(u32),
}

impl ProtocolId {
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Ethernet => "Ethernet",
            Self::Vlan => "VLAN",
            Self::Arp => "ARP",
            Self::Ipv4 => "IPv4",
            Self::Ipv6 => "IPv6",
            Self::Icmp => "ICMP",
            Self::Icmpv6 => "ICMPv6",
            Self::Ndp => "NDP",
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
            Self::Dns => "DNS",
            Self::Dhcp => "DHCP",
            Self::Gre => "GRE",
            Self::Vxlan => "VXLAN",
            Self::Unknown(_) => "Unknown",
        }
    }
}

/// Compact endpoint suitable for packet-table rows.
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub struct EndpointSummary {
    pub mac: Option<Arc<str>>,
    pub ip: Option<IpAddr>,
}

impl fmt::Display for EndpointSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(ip) = self.ip {
            ip.fmt(f)
        } else if let Some(mac) = &self.mac {
            mac.fmt(f)
        } else {
            f.write_str("—")
        }
    }
}

/// Summary of the TCP flag byte.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub struct TcpFlagsSummary {
    pub fin: bool,
    pub syn: bool,
    pub rst: bool,
    pub psh: bool,
    pub ack: bool,
    pub urg: bool,
    pub ece: bool,
    pub cwr: bool,
}

impl TcpFlagsSummary {
    pub fn from_bits(bits: u8) -> Self {
        Self {
            fin: bits & 0x01 != 0,
            syn: bits & 0x02 != 0,
            rst: bits & 0x04 != 0,
            psh: bits & 0x08 != 0,
            ack: bits & 0x10 != 0,
            urg: bits & 0x20 != 0,
            ece: bits & 0x40 != 0,
            cwr: bits & 0x80 != 0,
        }
    }

    pub fn labels(self) -> impl Iterator<Item = &'static str> {
        [
            (self.fin, "FIN"),
            (self.syn, "SYN"),
            (self.rst, "RST"),
            (self.psh, "PSH"),
            (self.ack, "ACK"),
            (self.urg, "URG"),
            (self.ece, "ECE"),
            (self.cwr, "CWR"),
        ]
        .into_iter()
        .filter_map(|(set, name)| set.then_some(name))
    }
}

/// Decoded fields used by packet lists, filters, flows, and statistics.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PacketSummary {
    pub protocol: ProtocolId,
    pub source: EndpointSummary,
    pub destination: EndpointSummary,
    pub info: Arc<str>,
    pub vlan_id: Option<u16>,
    pub ip_protocol: Option<u8>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub tcp_flags: Option<TcpFlagsSummary>,
    #[serde(default)]
    pub tcp_sequence: Option<u32>,
    #[serde(default)]
    pub tcp_acknowledgment: Option<u32>,
}

impl Default for PacketSummary {
    fn default() -> Self {
        Self {
            protocol: ProtocolId::Unknown(0),
            source: EndpointSummary::default(),
            destination: EndpointSummary::default(),
            info: Arc::from("Raw packet data"),
            vlan_id: None,
            ip_protocol: None,
            src_port: None,
            dst_port: None,
            tcp_flags: None,
            tcp_sequence: None,
            tcp_acknowledgment: None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PacketParseIssue {
    pub message: Arc<str>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum PacketParseStatus {
    Parsed,
    Partial,
    Unsupported,
    Malformed(PacketParseIssue),
    Truncated(PacketParseIssue),
}

/// Original pcapng interface description, including opaque option values.
/// Endianness is retained because unknown option values cannot be transcoded.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub struct PcapNgInterfaceMetadata {
    pub big_endian: bool,
    pub description: Bytes,
}

/// Lossless source timestamp and packet options for pcapng round trips.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PcapNgPacketMetadata {
    pub interface: Arc<PcapNgInterfaceMetadata>,
    pub timestamp_units: u64,
    pub options: Bytes,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PacketRecord {
    pub id: PacketId,
    #[serde(default)]
    pub source_interface: Option<SessionInterfaceId>,
    #[serde(default)]
    pub source_timestamp_resolution: Option<TimestampResolution>,
    #[serde(default)]
    pub pcapng: Option<Arc<PcapNgPacketMetadata>>,
    pub timestamp: CaptureTimestamp,
    pub original_len: u32,
    pub captured_len: u32,
    pub bytes: Bytes,
    pub summary: PacketSummary,
    pub parse_status: PacketParseStatus,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawCapturePacket {
    pub sequence: u64,
    pub timestamp: CaptureTimestamp,
    pub original_len: u32,
    pub captured_len: u32,
    pub bytes: Bytes,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IngressPacket {
    pub source_interface: Option<SessionInterfaceId>,
    pub source_timestamp_resolution: Option<TimestampResolution>,
    pub pcapng: Option<Arc<PcapNgPacketMetadata>>,
    pub timestamp: CaptureTimestamp,
    pub original_len: u32,
    pub bytes: Bytes,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TimestampResolution {
    pub units_per_second: u64,
}

impl TimestampResolution {
    pub const MICROSECONDS: Self = Self {
        units_per_second: 1_000_000,
    };
    pub const NANOSECONDS: Self = Self {
        units_per_second: 1_000_000_000,
    };

    pub const fn new(units_per_second: u64) -> Option<Self> {
        if units_per_second == 0 {
            None
        } else {
            Some(Self { units_per_second })
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum RetentionPolicy {
    Unlimited,
    MaxPackets(u64),
    MaxBytes(u64),
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self::MaxBytes(512 * 1024 * 1024)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureCounters {
    /// None means the active backend does not expose a kernel loss counter.
    #[serde(default)]
    pub kernel_dropped: Option<u64>,
    pub packets_received: u64,
    pub bytes_received: u64,
    /// Cumulative accepted packets, including records subsequently evicted.
    pub packets_retained: u64,
    pub packets_dropped_queue: u64,
    pub packets_dropped_retention: u64,
    pub parse_failures: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum CaptureState {
    Idle,
    Starting,
    Running,
    Stopping,
    Stopped,
    Failed,
}

impl CaptureState {
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Idle, Self::Starting)
                | (
                    Self::Starting,
                    Self::Running | Self::Failed | Self::Stopping
                )
                | (Self::Running, Self::Stopping | Self::Failed)
                | (Self::Stopping, Self::Stopped | Self::Failed)
                | (Self::Stopped | Self::Failed, Self::Starting)
        ) || self as u8 == next as u8
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum CaptureFileFormat {
    Pcap,
    PcapNg,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum SessionSource {
    Live {
        interface: InterfaceId,
    },
    File {
        path: PathBuf,
        format: CaptureFileFormat,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ByteRange {
    pub offset: usize,
    pub length: usize,
}

impl ByteRange {
    pub fn end(&self) -> Option<usize> {
        self.offset.checked_add(self.length)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DetailSeverity {
    #[default]
    Normal,
    Warning,
    Error,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PacketDetailNode {
    pub id: DetailNodeId,
    pub label: Arc<str>,
    pub value: Option<Arc<str>>,
    pub byte_range: Option<ByteRange>,
    pub children: Arc<[PacketDetailNode]>,
    pub severity: DetailSeverity,
}

/// Cheaply cloneable cancellation signal for long-running work.
#[derive(Clone, Debug, Default)]
pub struct CancellationToken(Arc<AtomicBool>);

impl CancellationToken {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum UserErrorKind {
    Permission,
    MissingDependency,
    InvalidCaptureFile,
    UnsupportedCaptureFile,
    Io,
    OutOfMemoryProtection,
    Internal,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_rejects_invalid_nanoseconds() {
        assert!(CaptureTimestamp::from_unix_parts(1, 1_000_000_000).is_none());
    }

    #[test]
    fn state_machine_rejects_skipping_start() {
        assert!(!CaptureState::Idle.can_transition_to(CaptureState::Running));
        assert!(CaptureState::Idle.can_transition_to(CaptureState::Starting));
    }

    #[test]
    fn cancellation_is_shared() {
        let token = CancellationToken::default();
        let clone = token.clone();
        clone.cancel();
        assert!(token.is_cancelled());
    }
}
