//! Compile and evaluate Nexray display filters.
//!
//! [`FIELD_REGISTRY`] lists supported fields and types. Filters combine protocol
//! predicates and field comparisons with `&&`, `||`, `!`, and parentheses.
//! This syntax is separate from Wireshark's display-filter language.
//!
//! ```
//! let filter = nexray_filter::compile("tcp.dst_port == 80 || dns")?;
//! assert_eq!(filter.source(), "tcp.dst_port == 80 || dns");
//! # Ok::<(), nexray_filter::FilterError>(())
//! ```

use nexray_packet::layout::packet_layout;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

use nexray_core::{CancellationToken, PacketRecord, ProtocolId};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum FieldType {
    Boolean,
    Integer,
    IpAddress,
    Text,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub enum FieldId {
    FrameNumber,
    FrameLength,
    Protocol,
    EthernetSource,
    EthernetDestination,
    EthernetType,
    VlanId,
    ArpOpcode,
    IpSource,
    IpDestination,
    Ipv6Source,
    Ipv6Destination,
    IcmpType,
    IcmpCode,
    TcpSourcePort,
    TcpDestinationPort,
    TcpSyn,
    TcpAck,
    TcpRst,
    UdpSourcePort,
    UdpDestinationPort,
    DnsQueryName,
    DnsQueryType,
    DhcpMessageType,
    GreProtocolType,
    VxlanVni,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FieldDescriptor {
    pub id: FieldId,
    pub name: &'static str,
    pub value_type: FieldType,
    pub protocol: ProtocolId,
    pub description: &'static str,
}

const fn field(
    id: FieldId,
    name: &'static str,
    value_type: FieldType,
    protocol: ProtocolId,
    description: &'static str,
) -> FieldDescriptor {
    FieldDescriptor {
        id,
        name,
        value_type,
        protocol,
        description,
    }
}

pub const FIELD_REGISTRY: &[FieldDescriptor] = &[
    field(
        FieldId::FrameNumber,
        "frame.number",
        FieldType::Integer,
        ProtocolId::Ethernet,
        "Stable packet number",
    ),
    field(
        FieldId::FrameLength,
        "frame.len",
        FieldType::Integer,
        ProtocolId::Ethernet,
        "Original frame length",
    ),
    field(
        FieldId::Protocol,
        "protocol",
        FieldType::Text,
        ProtocolId::Ethernet,
        "Highest decoded protocol",
    ),
    field(
        FieldId::EthernetSource,
        "eth.src",
        FieldType::Text,
        ProtocolId::Ethernet,
        "Ethernet source address",
    ),
    field(
        FieldId::EthernetDestination,
        "eth.dst",
        FieldType::Text,
        ProtocolId::Ethernet,
        "Ethernet destination address",
    ),
    field(
        FieldId::EthernetType,
        "eth.type",
        FieldType::Integer,
        ProtocolId::Ethernet,
        "Ethernet type value",
    ),
    field(
        FieldId::VlanId,
        "vlan.id",
        FieldType::Integer,
        ProtocolId::Vlan,
        "VLAN identifier",
    ),
    field(
        FieldId::ArpOpcode,
        "arp.opcode",
        FieldType::Integer,
        ProtocolId::Arp,
        "ARP operation code",
    ),
    field(
        FieldId::IpSource,
        "ip.src",
        FieldType::IpAddress,
        ProtocolId::Ipv4,
        "IP source address",
    ),
    field(
        FieldId::IpDestination,
        "ip.dst",
        FieldType::IpAddress,
        ProtocolId::Ipv4,
        "IP destination address",
    ),
    field(
        FieldId::Ipv6Source,
        "ipv6.src",
        FieldType::IpAddress,
        ProtocolId::Ipv6,
        "IPv6 source address",
    ),
    field(
        FieldId::Ipv6Destination,
        "ipv6.dst",
        FieldType::IpAddress,
        ProtocolId::Ipv6,
        "IPv6 destination address",
    ),
    field(
        FieldId::IcmpType,
        "icmp.type",
        FieldType::Integer,
        ProtocolId::Icmp,
        "ICMP or ICMPv6 message type",
    ),
    field(
        FieldId::IcmpCode,
        "icmp.code",
        FieldType::Integer,
        ProtocolId::Icmp,
        "ICMP or ICMPv6 message code",
    ),
    field(
        FieldId::TcpSourcePort,
        "tcp.src_port",
        FieldType::Integer,
        ProtocolId::Tcp,
        "TCP source port",
    ),
    field(
        FieldId::TcpDestinationPort,
        "tcp.dst_port",
        FieldType::Integer,
        ProtocolId::Tcp,
        "TCP destination port",
    ),
    field(
        FieldId::TcpSyn,
        "tcp.flags.syn",
        FieldType::Boolean,
        ProtocolId::Tcp,
        "TCP SYN flag",
    ),
    field(
        FieldId::TcpAck,
        "tcp.flags.ack",
        FieldType::Boolean,
        ProtocolId::Tcp,
        "TCP ACK flag",
    ),
    field(
        FieldId::TcpRst,
        "tcp.flags.rst",
        FieldType::Boolean,
        ProtocolId::Tcp,
        "TCP RST flag",
    ),
    field(
        FieldId::UdpSourcePort,
        "udp.src_port",
        FieldType::Integer,
        ProtocolId::Udp,
        "UDP source port",
    ),
    field(
        FieldId::UdpDestinationPort,
        "udp.dst_port",
        FieldType::Integer,
        ProtocolId::Udp,
        "UDP destination port",
    ),
    field(
        FieldId::DnsQueryName,
        "dns.qname",
        FieldType::Text,
        ProtocolId::Dns,
        "DNS query name",
    ),
    field(
        FieldId::DnsQueryType,
        "dns.qtype",
        FieldType::Integer,
        ProtocolId::Dns,
        "DNS query type",
    ),
    field(
        FieldId::DhcpMessageType,
        "dhcp.type",
        FieldType::Integer,
        ProtocolId::Dhcp,
        "DHCP message type option",
    ),
    field(
        FieldId::GreProtocolType,
        "gre.protocol",
        FieldType::Integer,
        ProtocolId::Gre,
        "GRE encapsulated protocol type",
    ),
    field(
        FieldId::VxlanVni,
        "vxlan.vni",
        FieldType::Integer,
        ProtocolId::Vxlan,
        "VXLAN network identifier",
    ),
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompareOp {
    Eq,
    NotEq,
    Greater,
    GreaterEq,
    Less,
    LessEq,
    Contains,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Value {
    Boolean(bool),
    Integer(u64),
    IpAddress(IpAddr),
    Text(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Expr {
    Protocol(ProtocolId),
    Exists(FieldId),
    Compare {
        field: FieldId,
        op: CompareOp,
        value: Value,
    },
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
/// A filter error and its half-open UTF-8 byte range in the input.
pub struct Diagnostic {
    pub message: String,
    pub start: usize,
    pub end: usize,
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
#[error("{diagnostic}", diagnostic = .0.message)]
pub struct FilterError(pub Diagnostic);

#[derive(Clone, Debug)]
pub struct CompiledFilter {
    source: String,
    expression: Expr,
}

impl CompiledFilter {
    pub fn source(&self) -> &str {
        &self.source
    }
    pub fn expression(&self) -> &Expr {
        &self.expression
    }
    pub fn matches(&self, packet: &PacketRecord) -> bool {
        evaluate(&self.expression, packet)
    }
}

/// Parses and type-checks a filter, limited to 64 KiB of input and 256 tokens.
pub fn compile(source: &str) -> Result<CompiledFilter, FilterError> {
    // Bound both allocation and every recursive AST operation, including Drop.
    const MAX_SOURCE_BYTES: usize = 64 * 1024;
    const MAX_TOKENS: usize = 256;
    if source.len() > MAX_SOURCE_BYTES {
        return Err(FilterError(Diagnostic {
            message: "filter exceeds the 64 KiB input limit".to_owned(),
            start: 0,
            end: source.len(),
        }));
    }
    let tokens = Lexer::new(source)
        .take(MAX_TOKENS + 1)
        .collect::<Result<Vec<_>, _>>()?;
    if tokens.len() > MAX_TOKENS {
        return Err(FilterError(Diagnostic {
            message: "filter exceeds the 256-token complexity limit".to_owned(),
            start: tokens[MAX_TOKENS].start,
            end: source.len(),
        }));
    }
    let expression = Parser::new(source, tokens).parse()?;
    Ok(CompiledFilter {
        source: source.to_owned(),
        expression,
    })
}

/// Returns matching IDs in input order, stopping early if cancelled.
///
/// Cancellation returns the matches collected so far.
pub fn scan(
    filter: &CompiledFilter,
    packets: impl IntoIterator<Item = PacketRecord>,
    cancellation: &CancellationToken,
) -> Vec<nexray_core::PacketId> {
    packets
        .into_iter()
        .take_while(|_| !cancellation.is_cancelled())
        .filter(|packet| filter.matches(packet))
        .map(|packet| packet.id)
        .collect()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FilterScanUpdate {
    pub scanned_packets: usize,
    pub total_packets: usize,
    pub matching_packet_ids: Arc<[nexray_core::PacketId]>,
    pub complete: bool,
    pub cancelled: bool,
}

/// Scans packets and publishes batches of matching IDs, followed by a final update.
///
/// Updates contain matches since the previous callback; the return value contains
/// all matches collected. A zero chunk size is treated as one. Cancellation
/// returns partial matches and marks the final update as cancelled.
pub fn scan_progressive(
    filter: &CompiledFilter,
    packets: &[PacketRecord],
    cancellation: &CancellationToken,
    chunk_size: usize,
    mut publish: impl FnMut(FilterScanUpdate),
) -> Vec<nexray_core::PacketId> {
    let chunk_size = chunk_size.max(1);
    let mut matches = Vec::new();
    let mut delta = Vec::new();
    let mut scanned = 0;
    for packet in packets {
        if cancellation.is_cancelled() {
            publish(FilterScanUpdate {
                scanned_packets: scanned,
                total_packets: packets.len(),
                matching_packet_ids: Arc::from(delta),
                complete: false,
                cancelled: true,
            });
            return matches;
        }
        scanned += 1;
        if filter.matches(packet) {
            matches.push(packet.id);
            delta.push(packet.id);
        }
        if scanned % chunk_size == 0 {
            publish(FilterScanUpdate {
                scanned_packets: scanned,
                total_packets: packets.len(),
                matching_packet_ids: Arc::from(std::mem::take(&mut delta)),
                complete: false,
                cancelled: false,
            });
        }
    }
    let cancelled = cancellation.is_cancelled();
    publish(FilterScanUpdate {
        scanned_packets: scanned,
        total_packets: packets.len(),
        matching_packet_ids: Arc::from(delta),
        complete: !cancelled,
        cancelled,
    });
    matches
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum TokenKind {
    Word(String),
    String(String),
    Number(u64),
    Eq,
    NotEq,
    Greater,
    GreaterEq,
    Less,
    LessEq,
    And,
    Or,
    Not,
    LeftParen,
    RightParen,
    Contains,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Token {
    kind: TokenKind,
    start: usize,
    end: usize,
}

struct Lexer<'a> {
    source: &'a str,
    cursor: usize,
}

impl<'a> Lexer<'a> {
    fn new(source: &'a str) -> Self {
        Self { source, cursor: 0 }
    }
    fn error(&self, start: usize, message: impl Into<String>) -> FilterError {
        FilterError(Diagnostic {
            message: message.into(),
            start,
            end: self.cursor.max(start + 1),
        })
    }
}

impl Iterator for Lexer<'_> {
    type Item = Result<Token, FilterError>;
    fn next(&mut self) -> Option<Self::Item> {
        while self
            .source
            .as_bytes()
            .get(self.cursor)
            .is_some_and(u8::is_ascii_whitespace)
        {
            self.cursor += 1;
        }
        let start = self.cursor;
        let byte = *self.source.as_bytes().get(self.cursor)?;
        self.cursor += 1;
        let simple = |kind, end| Ok(Token { kind, start, end });
        Some(match byte {
            b'(' => simple(TokenKind::LeftParen, self.cursor),
            b')' => simple(TokenKind::RightParen, self.cursor),
            b'!' if self.source.as_bytes().get(self.cursor) == Some(&b'=') => {
                self.cursor += 1;
                simple(TokenKind::NotEq, self.cursor)
            }
            b'!' => simple(TokenKind::Not, self.cursor),
            b'=' if self.source.as_bytes().get(self.cursor) == Some(&b'=') => {
                self.cursor += 1;
                simple(TokenKind::Eq, self.cursor)
            }
            b'>' if self.source.as_bytes().get(self.cursor) == Some(&b'=') => {
                self.cursor += 1;
                simple(TokenKind::GreaterEq, self.cursor)
            }
            b'>' => simple(TokenKind::Greater, self.cursor),
            b'<' if self.source.as_bytes().get(self.cursor) == Some(&b'=') => {
                self.cursor += 1;
                simple(TokenKind::LessEq, self.cursor)
            }
            b'<' => simple(TokenKind::Less, self.cursor),
            b'&' if self.source.as_bytes().get(self.cursor) == Some(&b'&') => {
                self.cursor += 1;
                simple(TokenKind::And, self.cursor)
            }
            b'|' if self.source.as_bytes().get(self.cursor) == Some(&b'|') => {
                self.cursor += 1;
                simple(TokenKind::Or, self.cursor)
            }
            b'"' => {
                let content_start = self.cursor;
                while self
                    .source
                    .as_bytes()
                    .get(self.cursor)
                    .is_some_and(|value| *value != b'"')
                {
                    self.cursor += 1;
                }
                if self.source.as_bytes().get(self.cursor) != Some(&b'"') {
                    return Some(Err(self.error(start, "unterminated string literal")));
                }
                let value = self.source[content_start..self.cursor].to_owned();
                self.cursor += 1;
                simple(TokenKind::String(value), self.cursor)
            }
            value if value.is_ascii_digit() => {
                while self
                    .source
                    .as_bytes()
                    .get(self.cursor)
                    .is_some_and(|value| {
                        value.is_ascii_alphanumeric() || matches!(value, b'.' | b':' | b'_')
                    })
                {
                    self.cursor += 1;
                }
                let raw = &self.source[start..self.cursor];
                if raw.contains('.') || raw.contains(':') {
                    simple(TokenKind::Word(raw.to_owned()), self.cursor)
                } else {
                    match raw.replace('_', "").parse() {
                        Ok(value) => simple(TokenKind::Number(value), self.cursor),
                        Err(_) => Err(self.error(start, "invalid integer")),
                    }
                }
            }
            value if value.is_ascii_alphabetic() || matches!(value, b'_' | b':') => {
                while self
                    .source
                    .as_bytes()
                    .get(self.cursor)
                    .is_some_and(|value| {
                        value.is_ascii_alphanumeric() || matches!(value, b'_' | b'.' | b':' | b'-')
                    })
                {
                    self.cursor += 1;
                }
                let word = &self.source[start..self.cursor];
                simple(
                    if word.eq_ignore_ascii_case("contains") {
                        TokenKind::Contains
                    } else if word.eq_ignore_ascii_case("and") {
                        TokenKind::And
                    } else if word.eq_ignore_ascii_case("or") {
                        TokenKind::Or
                    } else if word.eq_ignore_ascii_case("not") {
                        TokenKind::Not
                    } else {
                        TokenKind::Word(word.to_owned())
                    },
                    self.cursor,
                )
            }
            _ => Err(self.error(
                start,
                format!("unexpected character `{}`", char::from(byte)),
            )),
        })
    }
}

struct Parser<'a> {
    source: &'a str,
    tokens: Vec<Token>,
    cursor: usize,
}

impl<'a> Parser<'a> {
    fn new(source: &'a str, tokens: Vec<Token>) -> Self {
        Self {
            source,
            tokens,
            cursor: 0,
        }
    }
    fn parse(mut self) -> Result<Expr, FilterError> {
        if self.tokens.is_empty() {
            return Err(self.error_here("filter is empty"));
        }
        let expression = self.parse_or()?;
        if let Some(token) = self.peek() {
            return Err(FilterError(Diagnostic {
                message: "unexpected token".to_owned(),
                start: token.start,
                end: token.end,
            }));
        }
        Ok(expression)
    }
    fn parse_or(&mut self) -> Result<Expr, FilterError> {
        let mut expression = self.parse_and()?;
        while self.consume(|kind| matches!(kind, TokenKind::Or)).is_some() {
            expression = Expr::Or(Box::new(expression), Box::new(self.parse_and()?));
        }
        Ok(expression)
    }
    fn parse_and(&mut self) -> Result<Expr, FilterError> {
        let mut expression = self.parse_unary()?;
        while self
            .consume(|kind| matches!(kind, TokenKind::And))
            .is_some()
        {
            expression = Expr::And(Box::new(expression), Box::new(self.parse_unary()?));
        }
        Ok(expression)
    }
    fn parse_unary(&mut self) -> Result<Expr, FilterError> {
        if self
            .consume(|kind| matches!(kind, TokenKind::Not))
            .is_some()
        {
            return Ok(Expr::Not(Box::new(self.parse_unary()?)));
        }
        if self
            .consume(|kind| matches!(kind, TokenKind::LeftParen))
            .is_some()
        {
            let expression = self.parse_or()?;
            self.expect(|kind| matches!(kind, TokenKind::RightParen), "expected `)`")?;
            return Ok(expression);
        }
        self.parse_term()
    }
    fn parse_term(&mut self) -> Result<Expr, FilterError> {
        let token = self
            .advance()
            .cloned()
            .ok_or_else(|| self.error_here("expected field or protocol"))?;
        let TokenKind::Word(name) = &token.kind else {
            return Err(FilterError(Diagnostic {
                message: "expected field or protocol".to_owned(),
                start: token.start,
                end: token.end,
            }));
        };
        if let Some(protocol) = protocol_by_name(name) {
            return Ok(Expr::Protocol(protocol));
        }
        let descriptor = FIELD_REGISTRY
            .iter()
            .find(|field| field.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| {
                FilterError(Diagnostic {
                    message: format!("unknown field `{name}`"),
                    start: token.start,
                    end: token.end,
                })
            })?;
        let Some(operator) = self.consume_operator() else {
            return Ok(Expr::Exists(descriptor.id));
        };
        let value_token = self
            .advance()
            .cloned()
            .ok_or_else(|| self.error_here("expected comparison value"))?;
        let value = parse_value(descriptor.value_type, &value_token)?;
        if operator == CompareOp::Contains && descriptor.value_type != FieldType::Text {
            return Err(FilterError(Diagnostic {
                message: "`contains` requires a text field".to_owned(),
                start: token.start,
                end: value_token.end,
            }));
        }
        if descriptor.value_type == FieldType::Text
            && !matches!(
                operator,
                CompareOp::Eq | CompareOp::NotEq | CompareOp::Contains
            )
        {
            return Err(FilterError(Diagnostic {
                message: "text fields support only `==`, `!=`, and `contains`".to_owned(),
                start: token.start,
                end: value_token.end,
            }));
        }
        if matches!(
            descriptor.value_type,
            FieldType::Boolean | FieldType::IpAddress
        ) && !matches!(operator, CompareOp::Eq | CompareOp::NotEq)
        {
            return Err(FilterError(Diagnostic {
                message: "this field only supports equality comparisons".to_owned(),
                start: token.start,
                end: value_token.end,
            }));
        }
        Ok(Expr::Compare {
            field: descriptor.id,
            op: operator,
            value,
        })
    }
    fn consume_operator(&mut self) -> Option<CompareOp> {
        let op = match &self.peek()?.kind {
            TokenKind::Eq => CompareOp::Eq,
            TokenKind::NotEq => CompareOp::NotEq,
            TokenKind::Greater => CompareOp::Greater,
            TokenKind::GreaterEq => CompareOp::GreaterEq,
            TokenKind::Less => CompareOp::Less,
            TokenKind::LessEq => CompareOp::LessEq,
            TokenKind::Contains => CompareOp::Contains,
            _ => return None,
        };
        self.cursor += 1;
        Some(op)
    }
    fn expect(
        &mut self,
        predicate: impl FnOnce(&TokenKind) -> bool,
        message: &str,
    ) -> Result<Token, FilterError> {
        self.consume(predicate)
            .ok_or_else(|| self.error_here(message))
    }
    fn consume(&mut self, predicate: impl FnOnce(&TokenKind) -> bool) -> Option<Token> {
        let token = self.tokens.get(self.cursor)?;
        if !predicate(&token.kind) {
            return None;
        }
        self.cursor += 1;
        Some(token.clone())
    }
    fn advance(&mut self) -> Option<&Token> {
        let token = self.tokens.get(self.cursor);
        self.cursor += usize::from(token.is_some());
        token
    }
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.cursor)
    }
    fn error_here(&self, message: impl Into<String>) -> FilterError {
        let position = self.peek().map_or(self.source.len(), |token| token.start);
        FilterError(Diagnostic {
            message: message.into(),
            start: position,
            end: position.saturating_add(1).min(self.source.len()),
        })
    }
}

fn parse_value(field_type: FieldType, token: &Token) -> Result<Value, FilterError> {
    let invalid = || {
        FilterError(Diagnostic {
            message: format!("invalid {:?} value", field_type),
            start: token.start,
            end: token.end,
        })
    };
    match field_type {
        FieldType::Boolean => match &token.kind {
            TokenKind::Word(value) if value.eq_ignore_ascii_case("true") => {
                Ok(Value::Boolean(true))
            }
            TokenKind::Word(value) if value.eq_ignore_ascii_case("false") => {
                Ok(Value::Boolean(false))
            }
            _ => Err(invalid()),
        },
        FieldType::Integer => match token.kind {
            TokenKind::Number(value) => Ok(Value::Integer(value)),
            _ => Err(invalid()),
        },
        FieldType::IpAddress => match &token.kind {
            TokenKind::Word(value) => IpAddr::from_str(value)
                .map(Value::IpAddress)
                .map_err(|_| invalid()),
            _ => Err(invalid()),
        },
        FieldType::Text => match &token.kind {
            TokenKind::String(value) | TokenKind::Word(value) => Ok(Value::Text(value.clone())),
            _ => Err(invalid()),
        },
    }
}

fn protocol_by_name(name: &str) -> Option<ProtocolId> {
    [
        ("ethernet", ProtocolId::Ethernet),
        ("vlan", ProtocolId::Vlan),
        ("arp", ProtocolId::Arp),
        ("ipv4", ProtocolId::Ipv4),
        ("ipv6", ProtocolId::Ipv6),
        ("icmp", ProtocolId::Icmp),
        ("icmpv6", ProtocolId::Icmpv6),
        ("ndp", ProtocolId::Ndp),
        ("tcp", ProtocolId::Tcp),
        ("udp", ProtocolId::Udp),
        ("dns", ProtocolId::Dns),
        ("dhcp", ProtocolId::Dhcp),
        ("gre", ProtocolId::Gre),
        ("vxlan", ProtocolId::Vxlan),
    ]
    .into_iter()
    .find_map(|(candidate, protocol)| candidate.eq_ignore_ascii_case(name).then_some(protocol))
}

fn evaluate(expression: &Expr, packet: &PacketRecord) -> bool {
    match expression {
        Expr::Protocol(protocol) => protocol_present(*protocol, packet),
        Expr::Exists(field) => {
            field_value(*field, packet).is_some_and(|value| !matches!(value, Value::Boolean(false)))
        }
        Expr::Compare { field, op, value } => {
            field_value(*field, packet).is_some_and(|actual| compare(&actual, *op, value))
        }
        Expr::And(left, right) => evaluate(left, packet) && evaluate(right, packet),
        Expr::Or(left, right) => evaluate(left, packet) || evaluate(right, packet),
        Expr::Not(inner) => !evaluate(inner, packet),
    }
}

fn protocol_present(protocol: ProtocolId, packet: &PacketRecord) -> bool {
    let summary = &packet.summary;
    if summary.protocol == protocol {
        return true;
    }
    // A protocol predicate describes a layer, not only the highest decoded label.
    // In particular, DNS/DHCP/VXLAN conversations must still match `udp`.
    match protocol {
        ProtocolId::Ethernet => summary.source.mac.is_some() && summary.destination.mac.is_some(),
        ProtocolId::Vlan => summary.vlan_id.is_some(),
        ProtocolId::Ipv4 => {
            packet_layout(&packet.bytes).is_some_and(|layout| layout.ethertype == 0x0800)
        }
        ProtocolId::Ipv6 => {
            packet_layout(&packet.bytes).is_some_and(|layout| layout.ethertype == 0x86dd)
        }
        ProtocolId::Tcp => summary.ip_protocol == Some(6),
        ProtocolId::Udp => summary.ip_protocol == Some(17),
        ProtocolId::Icmpv6 => summary.ip_protocol == Some(58),
        _ => false,
    }
}

fn field_value(field: FieldId, packet: &PacketRecord) -> Option<Value> {
    let summary = &packet.summary;
    let layout = packet_layout(&packet.bytes);
    match field {
        FieldId::FrameNumber => Some(Value::Integer(packet.id.0)),
        FieldId::FrameLength => Some(Value::Integer(u64::from(packet.original_len))),
        FieldId::Protocol => Some(Value::Text(
            summary.protocol.display_name().to_ascii_lowercase(),
        )),
        FieldId::EthernetSource => summary
            .source
            .mac
            .as_ref()
            .map(|value| Value::Text(value.to_string())),
        FieldId::EthernetDestination => summary
            .destination
            .mac
            .as_ref()
            .map(|value| Value::Text(value.to_string())),
        FieldId::EthernetType => packet
            .bytes
            .get(12..14)
            .map(be_u16)
            .map(|value| Value::Integer(u64::from(value))),
        FieldId::VlanId => summary
            .vlan_id
            .map(|value| Value::Integer(u64::from(value))),
        FieldId::ArpOpcode if layout.is_some_and(|layout| layout.ethertype == 0x0806) => layout
            .and_then(|layout| {
                packet
                    .bytes
                    .get(layout.network_offset + 6..layout.network_offset + 8)
            })
            .map(be_u16)
            .map(|value| Value::Integer(u64::from(value))),
        FieldId::IpSource => summary.source.ip.map(Value::IpAddress),
        FieldId::IpDestination => summary.destination.ip.map(Value::IpAddress),
        FieldId::Ipv6Source => summary.source.ip.and_then(|address| {
            matches!(address, IpAddr::V6(_)).then_some(Value::IpAddress(address))
        }),
        FieldId::Ipv6Destination => summary.destination.ip.and_then(|address| {
            matches!(address, IpAddr::V6(_)).then_some(Value::IpAddress(address))
        }),
        FieldId::IcmpType => layout
            .filter(|layout| matches!(layout.ip_protocol, Some(1 | 58)))
            .and_then(|layout| {
                packet
                    .bytes
                    .get(..layout.network_end)?
                    .get(layout.transport_offset)
            })
            .map(|value| Value::Integer(u64::from(*value))),
        FieldId::IcmpCode => layout
            .filter(|layout| matches!(layout.ip_protocol, Some(1 | 58)))
            .and_then(|layout| {
                packet
                    .bytes
                    .get(..layout.network_end)?
                    .get(layout.transport_offset + 1)
            })
            .map(|value| Value::Integer(u64::from(*value))),
        FieldId::TcpSourcePort if summary.tcp_flags.is_some() => summary
            .src_port
            .map(|value| Value::Integer(u64::from(value))),
        FieldId::TcpDestinationPort if summary.tcp_flags.is_some() => summary
            .dst_port
            .map(|value| Value::Integer(u64::from(value))),
        FieldId::TcpSyn => summary.tcp_flags.map(|flags| Value::Boolean(flags.syn)),
        FieldId::TcpAck => summary.tcp_flags.map(|flags| Value::Boolean(flags.ack)),
        FieldId::TcpRst => summary.tcp_flags.map(|flags| Value::Boolean(flags.rst)),
        FieldId::UdpSourcePort if summary.tcp_flags.is_none() => summary
            .src_port
            .map(|value| Value::Integer(u64::from(value))),
        FieldId::UdpDestinationPort if summary.tcp_flags.is_none() => summary
            .dst_port
            .map(|value| Value::Integer(u64::from(value))),
        FieldId::DnsQueryName if summary.protocol == ProtocolId::Dns => {
            dns_question(packet).map(|question| Value::Text(question.name))
        }
        FieldId::DnsQueryType if summary.protocol == ProtocolId::Dns => {
            dns_question(packet).map(|question| Value::Integer(u64::from(question.query_type)))
        }
        FieldId::DhcpMessageType if summary.protocol == ProtocolId::Dhcp => {
            dhcp_message_type(packet).map(|value| Value::Integer(u64::from(value)))
        }
        FieldId::GreProtocolType if summary.protocol == ProtocolId::Gre => layout
            .and_then(|layout| {
                packet
                    .bytes
                    .get(..layout.network_end)?
                    .get(layout.transport_offset + 2..layout.transport_offset + 4)
            })
            .map(be_u16)
            .map(|value| Value::Integer(u64::from(value))),
        FieldId::VxlanVni if summary.protocol == ProtocolId::Vxlan => layout
            .and_then(|layout| {
                let offset = layout.udp_payload_offset?;
                packet
                    .bytes
                    .get(..layout.payload_end)?
                    .get(offset + 4..offset + 7)
            })
            .map(|bytes| {
                Value::Integer(
                    (u64::from(bytes[0]) << 16) | (u64::from(bytes[1]) << 8) | u64::from(bytes[2]),
                )
            }),
        _ => None,
    }
}

struct DnsQuestion {
    name: String,
    query_type: u16,
}

fn dns_question(packet: &PacketRecord) -> Option<DnsQuestion> {
    let layout = packet_layout(&packet.bytes)?;
    let offset = layout.udp_payload_offset?;
    let bytes = packet.bytes.get(..layout.payload_end)?;
    if be_u16(bytes.get(offset + 4..offset + 6)?) == 0 {
        return None;
    }
    bytes.get(offset..offset + 12)?;
    let mut cursor = offset + 12;
    let mut labels = Vec::new();
    for _ in 0..128 {
        let length = usize::from(*bytes.get(cursor)?);
        cursor += 1;
        if length == 0 {
            let question = bytes.get(cursor..cursor + 4)?;
            let query_type = be_u16(question);
            return Some(DnsQuestion {
                name: labels.join("."),
                query_type,
            });
        }
        if length > 63 || cursor - (offset + 12) + length >= 255 {
            return None;
        }
        labels.push(String::from_utf8_lossy(bytes.get(cursor..cursor + length)?).into_owned());
        cursor += length;
    }
    None
}

fn dhcp_message_type(packet: &PacketRecord) -> Option<u8> {
    let layout = packet_layout(&packet.bytes)?;
    let payload = layout.udp_payload_offset?;
    let offset = payload.checked_add(240)?;
    let bytes = packet.bytes.get(..layout.payload_end)?;
    if bytes.get(payload + 236..offset)? != [99, 130, 83, 99] {
        return None;
    }
    let mut cursor = offset;
    while cursor < bytes.len() {
        let option = *bytes.get(cursor)?;
        cursor += 1;
        match option {
            0 => continue,
            255 => return None,
            _ => {
                let length = usize::from(*bytes.get(cursor)?);
                cursor += 1;
                let value = bytes.get(cursor..cursor.checked_add(length)?)?;
                if option == 53 && length == 1 {
                    return value.first().copied();
                }
                cursor += length;
            }
        }
    }
    None
}

fn be_u16(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

fn compare(actual: &Value, operator: CompareOp, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::Integer(left), Value::Integer(right)) => order(*left, operator, *right),
        (Value::Boolean(left), Value::Boolean(right)) => equality(left == right, operator),
        (Value::IpAddress(left), Value::IpAddress(right)) => equality(left == right, operator),
        (Value::Text(left), Value::Text(right)) => match operator {
            CompareOp::Contains => left
                .to_ascii_lowercase()
                .contains(&right.to_ascii_lowercase()),
            CompareOp::Eq => left.eq_ignore_ascii_case(right),
            CompareOp::NotEq => !left.eq_ignore_ascii_case(right),
            _ => false,
        },
        _ => false,
    }
}
fn equality(equal: bool, operator: CompareOp) -> bool {
    match operator {
        CompareOp::Eq => equal,
        CompareOp::NotEq => !equal,
        _ => false,
    }
}
fn order(left: u64, operator: CompareOp, right: u64) -> bool {
    match operator {
        CompareOp::Eq => left == right,
        CompareOp::NotEq => left != right,
        CompareOp::Greater => left > right,
        CompareOp::GreaterEq => left >= right,
        CompareOp::Less => left < right,
        CompareOp::LessEq => left <= right,
        CompareOp::Contains => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use nexray_core::{
        CaptureTimestamp, EndpointSummary, PacketId, PacketParseStatus, PacketSummary,
        TcpFlagsSummary,
    };
    use std::sync::Arc;
    fn packet() -> PacketRecord {
        PacketRecord {
            id: PacketId(7),
            source_interface: None,
            source_timestamp_resolution: None,
            pcapng: None,
            timestamp: CaptureTimestamp::UNIX_EPOCH,
            original_len: 60,
            captured_len: 60,
            bytes: Bytes::new(),
            summary: PacketSummary {
                protocol: ProtocolId::Tcp,
                source: EndpointSummary {
                    mac: None,
                    ip: Some("192.0.2.1".parse().expect("IP")),
                },
                destination: EndpointSummary::default(),
                info: Arc::from("443 → 50000 [SYN]"),
                vlan_id: None,
                ip_protocol: Some(6),
                src_port: Some(443),
                dst_port: Some(50_000),
                tcp_flags: Some(TcpFlagsSummary {
                    syn: true,
                    ..Default::default()
                }),
                tcp_sequence: Some(1),
                tcp_acknowledgment: Some(0),
            },
            parse_status: PacketParseStatus::Parsed,
        }
    }

    #[test]
    fn dns_fields_do_not_read_padding_or_non_initial_fragments() {
        let mut bytes = vec![0_u8; 61];
        bytes[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
        bytes[14] = 0x45;
        bytes[16..18].copy_from_slice(&47_u16.to_be_bytes());
        bytes[23] = 17;
        bytes[34..36].copy_from_slice(&53_u16.to_be_bytes());
        bytes[38..40].copy_from_slice(&27_u16.to_be_bytes());
        bytes[46..48].copy_from_slice(&1_u16.to_be_bytes());
        bytes[54..61].copy_from_slice(&[1, b'a', 0, 0, 1, 0, 1]);
        let mut record = packet();
        record.summary.protocol = ProtocolId::Dns;
        record.bytes = Bytes::from(bytes.clone());
        let query = compile("dns.qname == \"a\"").expect("query");
        assert!(query.matches(&record));
        for (offset, value) in [(38, 8_u16), (16, 28), (20, 1)] {
            let mut malformed = bytes.clone();
            malformed[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
            record.bytes = Bytes::from(malformed);
            assert!(!query.matches(&record), "offset {offset}");
        }
    }

    #[test]
    fn transport_predicates_include_application_protocols() {
        for protocol in [ProtocolId::Dns, ProtocolId::Dhcp, ProtocolId::Vxlan] {
            let mut packet = packet();
            packet.summary.protocol = protocol;
            packet.summary.ip_protocol = Some(17);
            packet.summary.tcp_flags = None;
            assert!(
                compile("udp && udp.src_port == 443")
                    .expect("filter")
                    .matches(&packet)
            );
            assert!(!compile("tcp").expect("filter").matches(&packet));
            assert!(!compile("protocol == udp").expect("filter").matches(&packet));
        }
        let mut packet = packet();
        packet.summary.protocol = ProtocolId::Ndp;
        packet.summary.ip_protocol = Some(58);
        packet.summary.tcp_flags = None;
        assert!(compile("icmpv6 && ndp").expect("filter").matches(&packet));
    }
    #[test]
    fn rejects_excessive_filter_complexity_before_building_an_ast() {
        for source in [
            format!("{}tcp", "!".repeat(10_000)),
            format!("{}tcp{}", "(".repeat(10_000), ")".repeat(10_000)),
            vec!["tcp"; 10_000].join(" or "),
            " ".repeat(65_537),
        ] {
            assert!(compile(&source).is_err());
        }
        let filter = compile(&format!("{}tcp", "!".repeat(255))).expect("bounded AST");
        let _ = filter.clone();
    }

    #[test]
    fn precedence_and_negation_work() {
        assert!(
            compile("tcp && tcp.src_port == 443 && !tcp.flags.ack")
                .expect("valid filter")
                .matches(&packet())
        );
    }
    #[test]
    fn ip_comparison_works() {
        assert!(
            compile("ip.src == 192.0.2.1")
                .expect("valid filter")
                .matches(&packet())
        );
    }

    #[test]
    fn compressed_ipv6_literals_match() {
        for address in ["::", "::1", "::ffff:192.0.2.1", "2001:db8::1"] {
            let mut packet = packet();
            packet.summary.source.ip = Some(address.parse().expect("IPv6"));
            assert!(
                compile(&format!("ip.src == {address}"))
                    .expect("IPv6 filter")
                    .matches(&packet)
            );
        }
    }

    #[test]
    fn rejects_unsupported_text_ordering() {
        for operator in [">", ">=", "<", "<="] {
            assert!(compile(&format!("protocol {operator} tcp")).is_err());
            assert!(compile(&format!("frame.len {operator} 60")).is_ok());
        }
        for operator in ["==", "!=", "contains"] {
            assert!(compile(&format!("protocol {operator} tcp")).is_ok());
        }
    }

    #[test]
    fn progressive_scan_observes_cancellation_at_the_final_boundary() {
        let filter = compile("tcp").expect("filter");
        for packets in [vec![], vec![packet()]] {
            let cancellation = CancellationToken::default();
            if packets.is_empty() {
                cancellation.cancel();
            }
            let mut updates = Vec::new();
            scan_progressive(&filter, &packets, &cancellation, 1, |update| {
                cancellation.cancel();
                updates.push(update);
            });
            let last = updates.last().expect("terminal update");
            assert!(last.cancelled);
            assert!(!last.complete);
        }
    }
    #[test]
    fn diagnostics_identify_unknown_field() {
        let error = compile("made.up == 1").expect_err("invalid field");
        assert_eq!((error.0.start, error.0.end), (0, 7));
    }
    #[test]
    fn parenthesized_or_works() {
        assert!(
            compile("udp || (tcp && frame.len >= 60)")
                .expect("valid filter")
                .matches(&packet())
        );
    }

    #[test]
    fn textual_boolean_operators_are_case_insensitive() {
        let filter =
            compile("tcp AND NOT (tcp.dst_port == 80 OR tcp.dst_port == 443)").expect("filter");
        let mut candidate = packet();
        candidate.summary.dst_port = Some(22);
        assert!(filter.matches(&candidate));
    }

    #[test]
    fn progressive_scan_publishes_bounded_deltas_and_final_state() {
        let filter = compile("tcp").expect("filter");
        let packets = (1..=5)
            .map(|id| {
                let mut packet = packet();
                packet.id = PacketId(id);
                packet
            })
            .collect::<Vec<_>>();
        let mut updates = Vec::new();
        let matches = scan_progressive(
            &filter,
            &packets,
            &CancellationToken::default(),
            2,
            |update| updates.push(update),
        );
        assert_eq!(matches.len(), 5);
        assert_eq!(updates.len(), 3);
        assert!(updates.last().is_some_and(|update| update.complete));
        assert_eq!(
            updates
                .iter()
                .map(|update| update.matching_packet_ids.len())
                .sum::<usize>(),
            5
        );
    }

    #[test]
    fn progressive_scan_reports_cancellation_without_a_final_snapshot() {
        let filter = compile("tcp").expect("filter");
        let packets = vec![packet(); 8];
        let cancellation = CancellationToken::default();
        let cancel_after_first = cancellation.clone();
        let mut updates = Vec::new();
        let matches = scan_progressive(&filter, &packets, &cancellation, 2, |update| {
            if updates.is_empty() {
                cancel_after_first.cancel();
            }
            updates.push(update);
        });
        assert_eq!(matches.len(), 2);
        assert!(updates.last().is_some_and(|update| update.cancelled));
        assert!(!updates.last().is_some_and(|update| update.complete));
    }

    #[test]
    fn field_registry_is_unique_and_every_descriptor_compiles() {
        let mut names = std::collections::BTreeSet::new();
        for descriptor in FIELD_REGISTRY {
            assert!(
                names.insert(descriptor.name),
                "duplicate {}",
                descriptor.name
            );
            let source = match descriptor.value_type {
                FieldType::Boolean => format!("{} == true", descriptor.name),
                FieldType::Integer => format!("{} == 0", descriptor.name),
                FieldType::IpAddress => format!("{} == 192.0.2.1", descriptor.name),
                FieldType::Text => format!("{} contains \"test\"", descriptor.name),
            };
            assert!(compile(&source).is_ok(), "{source}");
        }
        assert_eq!(names.len(), FIELD_REGISTRY.len());
    }
}
