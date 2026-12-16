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

mod evaluate;
mod fields;
mod parser;

pub use fields::{FIELD_REGISTRY, FieldDescriptor, FieldId, FieldType};
pub use parser::compile;

use nexray_core::{CancellationToken, PacketRecord, ProtocolId};
use std::net::IpAddr;
use std::sync::Arc;
use thiserror::Error;

use evaluate::evaluate;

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

#[cfg(test)]
mod tests;
