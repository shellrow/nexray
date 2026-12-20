use nex_packet::icmp::IcmpPacket;
use nex_packet::icmpv6::Icmpv6Packet;
use nex_packet::ipv4::Ipv4Packet;
use nex_packet::ipv6::Ipv6Packet;
use nex_packet::packet::Packet as _;
use nex_packet::tcp::TcpPacket;
use nex_packet::udp::UdpPacket;
use nexray_core::{ByteRange, PacketRecord};
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChecksumStatus {
    Valid,
    Invalid,
    NotPresent,
    IndeterminatePossibleOffload,
}

impl ChecksumStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Valid => "Valid",
            Self::Invalid => "Invalid",
            Self::NotPresent => "Not present",
            Self::IndeterminatePossibleOffload => "Unverified (capture offload may apply)",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChecksumVerification {
    pub protocol: &'static str,
    pub status: ChecksumStatus,
    pub byte_range: ByteRange,
}

/// Validates supported checksums in a complete captured IPv4 or IPv6 packet.
///
/// Records without a source interface are treated as live captures: mismatches
/// are indeterminate because checksum offload may apply. File callers must retain
/// the reader's source interface to classify mismatches as invalid.
/// Transport checksums are skipped for fragments and IPv6 extension headers.
pub fn verify_checksums(record: &PacketRecord) -> Vec<ChecksumVerification> {
    let bytes = record.bytes.as_ref();
    let Some((network_offset, ethertype)) = network_offset(bytes) else {
        return Vec::new();
    };
    let definitive = record.source_interface.is_some();
    match ethertype {
        0x0800 => verify_ipv4_checksums(bytes, network_offset, definitive),
        0x86dd => verify_ipv6_checksums(bytes, network_offset, definitive),
        _ => Vec::new(),
    }
}

fn network_offset(bytes: &[u8]) -> Option<(usize, u16)> {
    if bytes.len() < 14 {
        return None;
    }
    let mut offset = 14_usize;
    let mut ethertype = u16::from_be_bytes([bytes[12], bytes[13]]);
    for _ in 0..2 {
        if !matches!(ethertype, 0x8100 | 0x88a8 | 0x9100) {
            break;
        }
        let header = bytes.get(offset..offset.checked_add(4)?)?;
        ethertype = u16::from_be_bytes([header[2], header[3]]);
        offset = offset.checked_add(4)?;
    }
    Some((offset, ethertype))
}

fn mismatch_status(definitive: bool) -> ChecksumStatus {
    if definitive {
        ChecksumStatus::Invalid
    } else {
        ChecksumStatus::IndeterminatePossibleOffload
    }
}

fn compared_status(observed: u16, calculated: u16, definitive: bool) -> ChecksumStatus {
    if observed == calculated {
        ChecksumStatus::Valid
    } else {
        mismatch_status(definitive)
    }
}

fn verify_ipv4_checksums(
    bytes: &[u8],
    offset: usize,
    definitive: bool,
) -> Vec<ChecksumVerification> {
    let Some(minimum) = bytes.get(offset..offset.saturating_add(20)) else {
        return Vec::new();
    };
    let header_length = usize::from(minimum[0] & 0x0f).saturating_mul(4);
    let total_length = usize::from(u16::from_be_bytes([minimum[2], minimum[3]]));
    if header_length < 20 || total_length < header_length {
        return Vec::new();
    }
    let Some(packet_bytes) = bytes.get(offset..offset.saturating_add(total_length)) else {
        return Vec::new();
    };
    let Ok(ip) = Ipv4Packet::try_from_buf(packet_bytes) else {
        return Vec::new();
    };
    let mut results = vec![ChecksumVerification {
        protocol: "IPv4",
        status: compared_status(
            ip.header.checksum,
            nex_packet::util::checksum(&packet_bytes[..header_length], 5),
            definitive,
        ),
        byte_range: ByteRange {
            offset: offset + 10,
            length: 2,
        },
    }];
    // A fragment is not a complete transport segment; its checksum cannot be
    // classified without reassembly, even if a transport header is present.
    if u16::from_be_bytes([minimum[6], minimum[7]]) & 0x3fff != 0 {
        return results;
    }
    let transport = &packet_bytes[header_length..];
    append_transport_checksum(
        &mut results,
        transport,
        offset + header_length,
        minimum[9],
        IpAddr::V4(ip.header.source),
        IpAddr::V4(ip.header.destination),
        definitive,
    );
    results
}

fn verify_ipv6_checksums(
    bytes: &[u8],
    offset: usize,
    definitive: bool,
) -> Vec<ChecksumVerification> {
    let Some(header) = bytes.get(offset..offset.saturating_add(40)) else {
        return Vec::new();
    };
    let payload_length = usize::from(u16::from_be_bytes([header[4], header[5]]));
    let Some(packet_bytes) = bytes.get(offset..offset.saturating_add(40 + payload_length)) else {
        return Vec::new();
    };
    let Ok(ip) = Ipv6Packet::try_from_buf(packet_bytes) else {
        return Vec::new();
    };
    let mut results = Vec::new();
    append_transport_checksum(
        &mut results,
        &packet_bytes[40..],
        offset + 40,
        header[6],
        IpAddr::V6(ip.header.source),
        IpAddr::V6(ip.header.destination),
        definitive,
    );
    results
}

fn transport_checksum(
    bytes: &[u8],
    skipword: usize,
    source: &IpAddr,
    destination: &IpAddr,
    protocol: nex_packet::ip::IpNextProtocol,
) -> u16 {
    match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            nex_packet::util::ipv4_checksum(bytes, skipword, &[], source, destination, protocol)
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            nex_packet::util::ipv6_checksum(bytes, skipword, &[], source, destination, protocol)
        }
        _ => 0,
    }
}

fn append_transport_checksum(
    results: &mut Vec<ChecksumVerification>,
    bytes: &[u8],
    offset: usize,
    protocol: u8,
    source: IpAddr,
    destination: IpAddr,
    definitive: bool,
) {
    let verification = match protocol {
        6 => TcpPacket::try_from_buf(bytes)
            .ok()
            .map(|packet| ChecksumVerification {
                protocol: "TCP",
                status: compared_status(
                    packet.header.checksum,
                    transport_checksum(
                        bytes,
                        8,
                        &source,
                        &destination,
                        nex_packet::ip::IpNextProtocol::Tcp,
                    ),
                    definitive,
                ),
                byte_range: ByteRange {
                    offset: offset + 16,
                    length: 2,
                },
            }),
        17 => UdpPacket::try_from_buf(bytes).ok().map(|packet| {
            let observed = packet.header.checksum;
            ChecksumVerification {
                protocol: "UDP",
                status: if observed == 0 && source.is_ipv4() {
                    ChecksumStatus::NotPresent
                } else {
                    compared_status(
                        observed,
                        nex_packet::udp::checksum(&packet, &source, &destination),
                        definitive,
                    )
                },
                byte_range: ByteRange {
                    offset: offset + 6,
                    length: 2,
                },
            }
        }),
        1 => IcmpPacket::try_from_buf(bytes)
            .ok()
            .map(|packet| ChecksumVerification {
                protocol: "ICMP",
                status: compared_status(
                    packet.header.checksum,
                    nex_packet::util::checksum(bytes, 1),
                    definitive,
                ),
                byte_range: ByteRange {
                    offset: offset + 2,
                    length: 2,
                },
            }),
        58 => match (source, destination) {
            (IpAddr::V6(source), IpAddr::V6(destination)) => Icmpv6Packet::try_from_buf(bytes)
                .ok()
                .map(|packet| ChecksumVerification {
                    protocol: "ICMPv6",
                    status: compared_status(
                        packet.header.checksum,
                        nex_packet::util::ipv6_checksum(
                            bytes,
                            1,
                            &[],
                            &source,
                            &destination,
                            nex_packet::ip::IpNextProtocol::Icmpv6,
                        ),
                        definitive,
                    ),
                    byte_range: ByteRange {
                        offset: offset + 2,
                        length: 2,
                    },
                }),
            _ => None,
        },
        _ => None,
    };
    if let Some(verification) = verification {
        results.push(verification);
    }
}
