# Data handling and limits

Nexray reads captures locally. It does not upload captures or perform
reverse-DNS lookups. Normal application logs omit packet payloads and filter
values; file-operation errors may include the selected path. Capture files,
exports, and recovery files can contain sensitive traffic. Settings store recent
file paths and display filters in plain text. Redact these, along with interface
names and addresses, before sharing diagnostics or screenshots.

## Capture files

The reader accepts Ethernet pcap and pcapng. It checks section versions (1.0
and 1.2 for pcapng), declared section lengths, block boundaries, option framing,
and interface timestamp settings. Unknown option values remain opaque.

| Resource | Limit |
| --- | --- |
| Captured packet | 64 MiB |
| Pcapng block | 64 MiB + 64 KiB + 32 bytes |
| Interfaces per section | 65,536 |
| Interface description or packet options | 64 KiB each |
| Interface metadata per section | 16 MiB |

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

The default live queue holds up to 16,384 packets and 64 MiB of payload.
Queue rejection and retention eviction have separate counters. Kernel drops
are unknown. Live retention defaults to a 512 MiB estimate. Unlimited retention
can exhaust memory. Byte retention accounts for payloads, records,
summary text, and pcapng metadata. Allocator overhead, shared backing
allocations, UI data, and snapshots can use additional memory.

Conversations and endpoints are each capped at 65,536 keys. New-key omissions
are reported in Diagnostics and statistics. Timeline buckets merge adaptively
to at most 4,096 entries while preserving packet and byte totals. Displayed
statistics expire when matching packets are evicted; stop capture and reapply
the filter to refresh them.

Filter input is limited to 64 KiB and 256 tokens. Packet parsing is bounded by
captured and declared lengths, with at most two VLAN tags and 255 bytes
per uncompressed DNS question name.

Settings files are limited to 1 MiB and validated on read and write. If a file
uses a newer schema, Nexray loads defaults and leaves the original intact.

## Recovery and saving

Recovery files use owner-only creation permissions on Unix. Each live session
can write up to 256 MiB, with at most four reserved slots in a 1 GiB directory
budget. Active files are locked and excluded from recovery discovery. Existing
recoveries are not deleted to make room; failures appear in Diagnostics and
live status.

The recovery writer runs before retention eviction. It stops on the first write
error or when its budget is exhausted. Capture can continue without recovery.
A recovery file can exceed the import memory budget even within the disk limit
because each decoded packet adds metadata.

Buffers flush on idle, stop, and every 256 packets. An interrupted final record
may be omitted during recovery, while the original file is preserved. Recovery
does not guarantee protection against power loss or replace a full-session save.

A successful full save of the final retained generation lets Nexray remove the
live recovery file. Explicitly discarding a session also discards its recovery.
A partial export never marks the session saved. Preserve recovery files separately
if you need packets that have already been evicted.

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
