//! Memory-bounded packet session storage.
//!
//! [`PacketStore`] retains packets in insertion order and evicts the oldest when
//! its [`RetentionPolicy`] is exceeded. Byte limits include records, payloads,
//! summary text, and pcapng metadata; they are not process memory limits.
//! Snapshots clone records and share their payload allocations, so a snapshot can
//! keep bytes alive after the store evicts them.

use nexray_core::{PacketId, PacketRecord, RetentionPolicy};
use parking_lot::RwLock;
use std::collections::VecDeque;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AppendOutcome {
    pub retained: bool,
    pub evicted_packets: u64,
    pub evicted_bytes: u64,
}

#[derive(Debug)]
struct State {
    records: VecDeque<PacketRecord>,
    retained_bytes: u64,
    retained_cost: u64,
    generation: u64,
    ordered_ids: bool,
}

impl State {
    fn metadata(&self) -> PacketStoreMetadata {
        PacketStoreMetadata {
            generation: self.generation,
            retained_packets: self.records.len(),
            retained_bytes: self.retained_bytes,
            first_packet_id: self.records.front().map(|record| record.id),
        }
    }
}

#[derive(Debug)]
pub struct PacketStore {
    retention: RetentionPolicy,
    state: RwLock<State>,
}

impl PacketStore {
    pub fn new(retention: RetentionPolicy) -> Self {
        Self {
            retention,
            state: RwLock::new(State {
                records: VecDeque::new(),
                retained_bytes: 0,
                retained_cost: 0,
                generation: 0,
                ordered_ids: true,
            }),
        }
    }
    /// Appends a packet and evicts older records as needed.
    ///
    /// A packet larger than the byte budget is rejected without evicting records.
    pub fn append(&self, record: PacketRecord) -> AppendOutcome {
        let record_bytes = record.bytes.len() as u64;
        let record_cost = retained_cost(&record);
        if matches!(self.retention, RetentionPolicy::MaxPackets(0))
            || matches!(self.retention, RetentionPolicy::MaxBytes(limit) if record_cost > limit)
        {
            return AppendOutcome {
                retained: false,
                evicted_packets: 0,
                evicted_bytes: 0,
            };
        }
        let mut state = self.state.write();
        state.retained_bytes = state.retained_bytes.saturating_add(record_bytes);
        state.retained_cost = state.retained_cost.saturating_add(record_cost);
        state.ordered_ids &= state.records.back().is_none_or(|last| last.id < record.id);
        state.records.push_back(record);
        state.generation = state.generation.saturating_add(1);
        let mut outcome = AppendOutcome {
            retained: true,
            ..AppendOutcome::default()
        };
        while exceeds(self.retention, state.records.len(), state.retained_cost) {
            if let Some(evicted) = state.records.pop_front() {
                let length = evicted.bytes.len() as u64;
                state.retained_cost = state.retained_cost.saturating_sub(retained_cost(&evicted));
                state.retained_bytes = state.retained_bytes.saturating_sub(length);
                outcome.evicted_packets = outcome.evicted_packets.saturating_add(1);
                outcome.evicted_bytes = outcome.evicted_bytes.saturating_add(length);
            } else {
                break;
            }
        }
        outcome
    }
    pub fn get(&self, id: PacketId) -> Option<PacketRecord> {
        let state = self.state.read();
        if state.ordered_ids {
            state
                .records
                .binary_search_by_key(&id, |record| record.id)
                .ok()
                .and_then(|index| state.records.get(index))
                .cloned()
        } else {
            state.records.iter().find(|record| record.id == id).cloned()
        }
    }
    pub fn snapshot(&self) -> PacketStoreSnapshot {
        let (metadata, records) = self.snapshot_records();
        PacketStoreSnapshot {
            generation: metadata.generation,
            retained_bytes: metadata.retained_bytes,
            records: records.into(),
        }
    }

    /// Copies records and metadata under one read lock. Single consumers can
    /// filter this vector in place without cloning a shared snapshot again.
    pub fn snapshot_records(&self) -> (PacketStoreMetadata, Vec<PacketRecord>) {
        let state = self.state.read();
        (state.metadata(), state.records.iter().cloned().collect())
    }

    pub fn metadata(&self) -> PacketStoreMetadata {
        self.state.read().metadata()
    }
    /// Returns retained records appended after a previous generation.
    ///
    /// If the generation is invalid or some newer records have already been
    /// evicted, `reset` is true and the result contains all retained records.
    pub fn changes_since(&self, generation: u64) -> PacketStoreChanges {
        let state = self.state.read();
        let appended = state.generation.saturating_sub(generation);
        let reset = generation > state.generation
            || appended > u64::try_from(state.records.len()).unwrap_or(u64::MAX);
        let start = if reset {
            0
        } else {
            state
                .records
                .len()
                .saturating_sub(usize::try_from(appended).unwrap_or(usize::MAX))
        };
        PacketStoreChanges {
            generation: state.generation,
            retained_bytes: state.retained_bytes,
            first_packet_id: state.records.front().map(|record| record.id),
            reset,
            records: Arc::from(state.records.range(start..).cloned().collect::<Vec<_>>()),
        }
    }
    pub fn len(&self) -> usize {
        self.state.read().records.len()
    }
    pub fn is_empty(&self) -> bool {
        self.state.read().records.is_empty()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketStoreMetadata {
    pub generation: u64,
    pub retained_packets: usize,
    pub retained_bytes: u64,
    pub first_packet_id: Option<PacketId>,
}

#[derive(Clone, Debug)]
pub struct PacketStoreChanges {
    pub generation: u64,
    pub retained_bytes: u64,
    pub first_packet_id: Option<PacketId>,
    pub reset: bool,
    pub records: Arc<[PacketRecord]>,
}

// Charge the record and summary as well as payloads, so tiny packets cannot
// bypass a byte policy through metadata growth. Allocator overhead is excluded.
fn retained_cost(record: &PacketRecord) -> u64 {
    (std::mem::size_of::<PacketRecord>() as u64)
        .saturating_add(record.bytes.len() as u64)
        .saturating_add(record.summary.info.len() as u64)
        .saturating_add(
            record
                .summary
                .source
                .mac
                .as_ref()
                .map_or(0, |mac| mac.len() as u64),
        )
        .saturating_add(
            record
                .summary
                .destination
                .mac
                .as_ref()
                .map_or(0, |mac| mac.len() as u64),
        )
        .saturating_add(record.pcapng.as_ref().map_or(0, |metadata| {
            (std::mem::size_of::<nexray_core::PcapNgPacketMetadata>()
                + metadata.options.len()
                + metadata.interface.description.len()) as u64
        }))
}

fn exceeds(policy: RetentionPolicy, count: usize, bytes: u64) -> bool {
    match policy {
        RetentionPolicy::Unlimited => false,
        RetentionPolicy::MaxPackets(limit) => u64::try_from(count).unwrap_or(u64::MAX) > limit,
        RetentionPolicy::MaxBytes(limit) => bytes > limit,
    }
}

#[derive(Clone, Debug)]
pub struct PacketStoreSnapshot {
    pub generation: u64,
    pub retained_bytes: u64,
    pub records: Arc<[PacketRecord]>,
}

impl PacketStoreSnapshot {
    pub fn packet_ids(&self) -> Arc<[PacketId]> {
        Arc::from(
            self.records
                .iter()
                .map(|record| record.id)
                .collect::<Vec<_>>(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use nexray_core::{CaptureTimestamp, PacketParseStatus, PacketSummary};
    fn record(id: u64, length: usize) -> PacketRecord {
        PacketRecord {
            id: PacketId(id),
            source_interface: None,
            source_timestamp_resolution: None,
            pcapng: None,
            timestamp: CaptureTimestamp::UNIX_EPOCH,
            original_len: length as u32,
            captured_len: length as u32,
            bytes: Bytes::from(vec![0; length]),
            summary: PacketSummary::default(),
            parse_status: PacketParseStatus::Unsupported,
        }
    }
    #[test]
    fn lookup_handles_sparse_and_out_of_order_ids() {
        let store = PacketStore::new(RetentionPolicy::Unlimited);
        for id in [1, 5, 20] {
            store.append(record(id, 1));
        }
        assert_eq!(store.get(PacketId(5)).expect("sparse ID").id, PacketId(5));
        assert!(store.get(PacketId(2)).is_none());
        store.append(record(3, 1));
        assert_eq!(
            store.get(PacketId(3)).expect("out of order ID").id,
            PacketId(3)
        );
    }

    #[test]
    fn byte_budget_counts_actual_payload_and_bounds_empty_records() {
        let store = PacketStore::new(RetentionPolicy::MaxBytes(5));
        let mut inconsistent = record(1, 10);
        inconsistent.captured_len = 0;
        assert!(!store.append(inconsistent).retained);
        let store = PacketStore::new(RetentionPolicy::MaxBytes(retained_cost(&record(1, 0)) * 5));
        for id in 1..=100 {
            store.append(record(id, 0));
        }
        assert_eq!(store.len(), 5);
        assert_eq!(store.metadata().retained_bytes, 0);
    }

    #[test]
    fn byte_budget_includes_allocated_endpoint_text() {
        let mut packet = record(1, 0);
        let budget = retained_cost(&packet);
        packet.summary.source.mac = Some(Arc::from("02:00:00:00:00:01"));
        packet.summary.destination.mac = packet.summary.source.mac.clone();
        assert_eq!(retained_cost(&packet), budget + 34);
        assert!(
            !PacketStore::new(RetentionPolicy::MaxBytes(budget))
                .append(packet)
                .retained
        );
    }

    #[test]
    fn max_packets_evicts_oldest_and_preserves_ids() {
        let store = PacketStore::new(RetentionPolicy::MaxPackets(2));
        store.append(record(1, 10));
        store.append(record(2, 10));
        let outcome = store.append(record(3, 10));
        assert_eq!(outcome.evicted_packets, 1);
        assert!(store.get(PacketId(1)).is_none());
        assert_eq!(
            store.snapshot().packet_ids().as_ref(),
            &[PacketId(2), PacketId(3)]
        );
    }
    #[test]
    fn oversized_packet_is_rejected() {
        let store = PacketStore::new(RetentionPolicy::MaxBytes(5));
        assert!(!store.append(record(1, 10)).retained);
    }

    #[test]
    fn owned_snapshot_keeps_the_generation_and_records_together() {
        let store = PacketStore::new(RetentionPolicy::MaxPackets(1));
        store.append(record(1, 10));
        let (metadata, records) = store.snapshot_records();
        store.append(record(2, 20));
        assert_eq!(metadata.generation, 1);
        assert_eq!(metadata.retained_bytes, 10);
        assert_eq!(metadata.first_packet_id, Some(records[0].id));
        assert_eq!(records[0].id, PacketId(1));
        assert_eq!(store.metadata().generation, 2);
    }

    #[test]
    fn changes_since_returns_only_new_records() {
        let store = PacketStore::new(RetentionPolicy::Unlimited);
        store.append(record(1, 10));
        store.append(record(2, 10));
        let generation = store.metadata().generation;
        store.append(record(3, 10));
        let changes = store.changes_since(generation);
        assert!(!changes.reset);
        assert_eq!(changes.records.len(), 1);
        assert_eq!(changes.records[0].id, PacketId(3));
    }

    #[test]
    fn changes_since_resets_after_caller_falls_behind_retention() {
        let store = PacketStore::new(RetentionPolicy::MaxPackets(2));
        for id in 1..=5 {
            store.append(record(id, 10));
        }
        let changes = store.changes_since(0);
        assert!(changes.reset);
        assert_eq!(
            changes
                .records
                .iter()
                .map(|record| record.id)
                .collect::<Vec<_>>(),
            vec![PacketId(4), PacketId(5)]
        );
    }
}
