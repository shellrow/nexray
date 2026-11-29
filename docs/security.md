# Data handling and limits

Nexray reads captures locally. It does not upload captures or perform
reverse-DNS lookups. Normal application logs omit packet payloads and filter
values; file-operation errors may include the selected path. Capture files,
exports, and recovery files can contain sensitive traffic.

## Capture files

Only Ethernet link-layer data is supported. The reader validates lengths,
versions, padding, timestamp offsets, and pcapng options before using them.

| Resource | Limit |
| --- | --- |
| Captured packet | 64 MiB |
| Pcapng block | 64 MiB + 64 KiB + 32 bytes |
| Interfaces per section or output | 65,536 |
| Interface description or packet options | 64 KiB each |
| Interface metadata per section or output | 16 MiB |

Pcapng Simple Packet Blocks and obsolete Packet Blocks are rejected. Unknown
non-packet blocks are skipped. Pcapng export preserves source timestamp units,
interface descriptions, and packet options, including opaque options in their
original byte order. Interface numbers may change, but distinct interfaces
remain distinct. Section options and unknown blocks are not retained. Pcap
export cannot preserve pcapng metadata.

The GUI uses a default 512 MiB estimated record/payload import budget. It fails
if the budget would discard a packet. The `nexray-file` reader instead exposes
individual packets; callers that collect them must enforce a total budget.

## Memory and parsing

Live capture has separate queue and retention limits. Queue rejection and
retention eviction have separate counters; the backend does not expose kernel
drop counters. Byte retention accounts for payloads, records, summary text, and
pcapng metadata. It is not a whole-process memory limit: allocator overhead,
shared backing allocations, UI data, and snapshots can use additional memory.

Conversations and endpoints are each capped at 65,536 keys. New-key omissions
are reported in Diagnostics and statistics. Timeline buckets merge adaptively
to at most 4,096 entries while preserving packet and byte totals. Displayed
statistics expire when matching packets are evicted; stop capture and reapply
the filter to refresh them.

Filter input is limited to 64 KiB and 256 tokens. Packet parsing is bounded by
captured and declared lengths, with at most two VLAN tags and 128 DNS label
components. Settings files must be JSON objects with a supported unsigned
schema version and are limited to 1 MiB; values are validated on read and write.

## Recovery and saving

Recovery files use owner-only creation permissions on Unix. Each live session
can write up to 256 MiB, with at most four reserved slots in a 1 GiB directory
budget. Active files are locked and excluded from recovery discovery. Existing
recoveries are not deleted to make room; failures appear in Diagnostics and
live status.

Buffers flush on idle, stop, and every 256 packets. An interrupted final record
may be omitted during recovery, while the original file is preserved. Recovery
does not guarantee protection against power loss or replace a full-session save.

Saving writes and flushes a temporary file in the destination directory, then
checks cancellation before replacement. Errors before replacement preserve an
existing destination. A directory-sync failure after replacement reports that
the destination has already changed; the write cannot be rolled back.

## Checksums

Live checksum mismatches are indeterminate because hardware or operating-system
offload may fill in checksums after capture. Offline mismatches can be reported
as invalid. Transport checksums are not verified for fragmented IP packets or
IPv6 packets with extension headers. Nexray does not reassemble packets or TCP
streams.
