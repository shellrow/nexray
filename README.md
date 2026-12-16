# Nexray

[![Latest GitHub release](https://img.shields.io/github/v/release/shellrow/nexray)](https://github.com/shellrow/nexray/releases/latest)
[![License](https://img.shields.io/github/license/shellrow/nexray)](LICENSE)

Nexray is a native network packet analyzer for macOS, Linux, and Windows, written
in Rust. Capture traffic or open a pcap/pcapng file, filter packets, and inspect
protocol fields alongside their bytes.

<img src="assets/screenshots/packet-inspector.png" alt="Nexray packet list and DNS details, with the selected query name highlighted in the hex view" width="1100">

*Packet inspection on macOS using the included [sample capture](assets/samples/example.pcap).
The screenshots show synthetic traffic with documentation addresses and example domains.*

## Features

- Capture Ethernet traffic, open pcap/pcapng files, and export all, displayed, or
  selected packets.
- Inspect Ethernet, VLAN, ARP, IPv4/IPv6, TCP, UDP, ICMP/ICMPv6, NDP, DNS, DHCP,
  GRE, and VXLAN fields. Select a field to highlight its bytes; copy bytes as
  hex or ASCII.
- Filter by protocol, address, port, flags, and length, or search packet summaries.
- Analyze conversations and endpoints with directional counts, TCP handshake
  timing, and sequence/acknowledgment summaries.
- View traffic timelines, protocol counts, packet-size distributions, and top
  endpoints and conversations for all or displayed packets.
- Configure appearance, packet columns, time display, and live retention limits.
  Recover available packets after an interrupted live session.

<img src="assets/screenshots/traffic-statistics.png" alt="Nexray statistics showing packet and byte timelines, protocol counts, and packet-size distribution" width="1100">

*Statistics for the same sample capture.*

## Build from source

Build with Rust 1.95.0. `rust-toolchain.toml` selects the toolchain automatically
with rustup. `Cargo.lock` pins dependency versions.

### Prerequisites

| Platform | Build prerequisites | Live capture |
| --- | --- | --- |
| macOS | Xcode command line tools | Access to BPF devices through an administrator-approved setup |
| Linux (X11 or Wayland) | C/C++ compiler, pkg-config, fontconfig, Wayland, and xkbcommon-x11 development libraries | Raw-packet privileges; see [Linux setup](docs/setup.md#linux) |
| Windows | MSVC Rust toolchain, Visual Studio C++ build tools, and Windows SDK | Npcap-compatible runtime; see [Windows setup](docs/setup.md#windows) |

See [platform setup](docs/setup.md) for dependencies and capture permissions.

Offline file analysis does not require capture privileges or Npcap. Windows
builds do not require the Npcap SDK or import library.

### Build and launch

From the repository root:

```sh
cargo build --locked --package nexray
cargo run --locked -- assets/samples/example.pcap
```

The included sample contains 636 synthetic Ethernet packets: ARP, DNS, TCP,
ICMP, and UDP. It was generated locally without capturing network traffic and
is provided under the project's Apache-2.0 license.

Run `cargo run --locked` to start at interface selection. To open your own file:

```sh
cargo run --locked -- path/to/capture.pcapng
```

The executable is `target/debug/nexray` (`nexray.exe` on Windows).

## Usage

### Inspect and filter packets

1. Open a capture file. Nexray selects the first packet. Use the arrow keys,
   Page Up, or Page Down to move through the list. Hold Shift to extend a selection.
2. Expand a protocol in **Packet details** and choose a field to highlight its
   bytes. Click a hex or ASCII byte to reveal the corresponding field.
3. Enter a display filter and press Enter or choose **Apply**. **History**
   reapplies a recent filter. Esc restores the applied expression. The × next
   to **Apply** clears the filter.
4. Search packet summaries with Cmd+F on macOS or Ctrl+F on Linux and Windows.
   Enter finds the next match and Shift+Enter finds the previous one.
5. Open **Conversations**, **Endpoints**, or **Statistics** to explore the session.

These filters match 160, 282, and 22 packets respectively in the sample capture.

```text
tcp.dst_port == 80
udp && frame.len > 80
dns && dns.qname == "api.example.com"
```

F1 opens the supported fields and syntax. Nexray's filter language differs from
Wireshark's display-filter language. Settings controls appearance, time display,
capture limits, and packet columns.

### Capture live traffic

Select an interface and choose **Start Capture**, or launch with an interface
name from your system:

```sh
cargo run --locked -- --interface <name> --capture
```

`--interface` selects an interface, `--capture` starts capture, and
`--no-promiscuous` starts with promiscuous mode off for this launch.
Live options cannot be combined with a capture-file argument. Capture only
traffic you are authorized to inspect.

Use **Interfaces** to return to interface selection. This stops a running
capture and keeps the current session in memory. **Return to Capture** reopens
that session for analysis or saving. Select another interface and choose
**Start Capture** to begin a new session; unsaved packets require confirmation
before they are replaced.

### Save and recover sessions

**Save** reuses a destination when its extension matches the capture format.
Use **Save As** to keep the original intact. Nexray detects the format by
content and can also open `.cap` files. Save as `.pcapng` to preserve interface
descriptions, timestamp precision, and packet options. Saving as `.pcap` loses
pcapng metadata.

A full save includes packets retained at the time of the snapshot. Displayed and
selected packets can be exported separately. Stop capture before saving to
include packets still being processed. Evicted packets are absent from exports.

After an interruption, Nexray offers available recovery files at launch.
Recovery stores the beginning of a live session and stops at its disk limit.
Check **Diagnostics** for errors. Save recovered packets to a separate file
before removing any originals. See [data handling](docs/security.md) for limits.

## Limitations

- Only Ethernet link-layer captures are supported. macOS and Windows loopback
  and raw-IP tunnels are unavailable; Linux supports loopback but not raw-IP
  point-to-point tunnels. Monitor-mode Wi-Fi frames are not supported.
- Kernel capture filters, packet injection, IP reassembly, and TCP stream
  reassembly are not implemented. Snapshot truncation happens in the application.
- Import defaults to a 512 MiB estimated record/payload budget and fails rather
  than silently dropping packets. Split larger files before opening them.
  Live retention can be limited by bytes or packets. These budgets are not
  whole-process memory limits.
- Analysis tracks at most 65,536 conversations and endpoints and 4,096 adaptive
  time buckets. Omissions are reported. When retention evicts matching packets,
  stop capture and reapply the filter to refresh displayed statistics.
- Pcapng Simple Packet Blocks and obsolete Packet Blocks are rejected. Unknown
  non-packet blocks and section options are not retained on export.
- Live checksum mismatches are indeterminate because capture offload may apply.
  Transport checksums on fragmented packets and IPv6 extension-header chains
  are omitted. ARP address decoding supports Ethernet/IPv4; DNS question filters
  support the first uncompressed question.

## License

Apache-2.0. See [LICENSE](LICENSE).
