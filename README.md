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

Nexray uses [GUIC](https://github.com/foctal/guic) for the native UI,
[nex](https://github.com/shellrow/nex) for packet capture and parsing, and
[netdev](https://github.com/shellrow/netdev) for interface discovery.

## Build from source

Build with Rust 1.95.0. `rust-toolchain.toml` selects the toolchain automatically
when using rustup; `Cargo.lock` pins dependency versions.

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

The executable is `target/debug/nexray` (`nexray.exe` on Windows). See
[packaging](docs/packaging.md) for platform packages and signing instructions.

## Usage

### Inspect and filter packets

1. Open a capture file and select a packet in **Packets**.
2. Expand a protocol in **Packet Details** and select a field to highlight its
   bytes in **Packet Bytes**.
3. Enter a display filter and choose **Apply Filter**. Use **Clear** to show all
   packets again.
4. Open **Conversations**, **Endpoints**, or **Statistics** to explore the session.

Try these filters with the sample capture:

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
`--no-promiscuous` disables promiscuous mode. Live options cannot be combined
with a capture-file argument. Capture only on networks you are authorized to inspect.

Use **Interfaces** to return to interface selection. This stops a running
capture and keeps the current session in memory. **Return to Capture** reopens
that session for analysis or saving. Select another interface and choose
**Start Capture** to begin a new session; unsaved packets require confirmation
before they are replaced.

### Save and recover sessions

Save reuses the session destination; Save As chooses another path. Displayed
and selected packets can be exported separately. Prefer pcapng to retain source
interface descriptions, timestamp precision, and packet options. Pcap export
cannot preserve that metadata.

Live sessions have a bounded recovery file. After an interrupted session,
Nexray offers recoverable packets at the next launch. Recovery failures appear
in Diagnostics. A successful full-session save removes recovery only when it
covers the stopped session. Recovery is not a substitute for saving.

Nexray does not perform reverse-DNS lookups or transmit captures; normal logs
omit payloads.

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

See [data handling and limits](docs/security.md) for parser, memory, and recovery
limits.

## Contributing

Bug reports and focused pull requests are welcome. Include your OS, reproduction
steps, and expected behavior. Use a minimal synthetic capture when packet data
is needed; remove sensitive information before sharing files.

The Rust workspace separates capture, parsing, filtering, storage, flow analysis,
statistics, file I/O, and the UI into crates under `crates/`. Run the checks before
submitting changes:

```sh
cargo run --locked -p xtask -- check
```

This runs formatting, tests, Clippy, documentation checks, standalone fuzz and
benchmark compilation, and memory regression scenarios. See
[fuzzing](fuzz/README.md) and [benchmarks](benchmarks/README.md) for targeted runs.

Generate the crate API reference with `cargo doc --locked --workspace --no-deps`.
The [live capture example](crates/nexray-capture/examples/live_capture.rs) shows
how to receive packets without the GUI.

For UI or capture changes, also verify the affected behavior on the target
operating system. Automated tests do not cover native desktop and capture behavior.

## License

Apache-2.0. See [LICENSE](LICENSE).
