//! In-memory packet retention, conversation tracking, and capture statistics.
//!
//! The caller chooses the packet stream for each aggregator. Eviction from a
//! [packet store](store::PacketStore) does not change an existing aggregate.

pub mod flow;
pub mod stats;
pub mod store;
