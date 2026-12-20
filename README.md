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
  GRE, and VXLAN fields. Select a field to highlight its bytes and copy them
  as hex.
- Filter by protocol, address, port, flags, and length, or search packet summaries.
- View packet counts by IP endpoint. Inspect conversations for directional
  packet and byte counts, TCP handshake timing, and sequence/acknowledgment
  summaries.
- View traffic timelines, protocol counts, packet-size distributions, and top
  endpoints and conversations for all or displayed packets.
- Configure appearance, packet columns, time display, and live retention limits.
  Recover available packets after an interrupted live session.

<img src="assets/screenshots/traffic-statistics.png" alt="Nexray statistics showing packet and byte timelines, protocol counts, and packet-size distribution" width="1100">

*Statistics for the same sample capture.*

## Installation

### Download from GitHub Releases (recommended)

Open [GitHub Releases](https://github.com/shellrow/nexray/releases) and expand
**Assets** under the latest release. Choose the package for your operating
system and CPU architecture.

| Platform | Installation |
| --- | --- |
| macOS | Open the `.dmg` and drag **Nexray** to **Applications**. |
| Linux | Install the `.deb` or `.rpm` with your package manager, or make the `.AppImage` executable and run it directly. |
| Windows | Run the `.exe` installer and follow the prompts. |

Offline analysis requires no capture privileges or Npcap. For live capture,
see the [platform setup guide](docs/setup.md) for BPF access on macOS,
raw-packet privileges on Linux, and the Npcap-compatible runtime on Windows.

### Build from source

#### Prerequisites

Install [rustup](https://rustup.rs/) and the
[build dependencies for your platform](docs/setup.md). With rustup, Cargo
automatically selects Rust 1.95.0 from `rust-toolchain.toml`. The `--locked`
flag keeps dependency versions pinned to `Cargo.lock`.

| Platform | Build requirements |
| --- | --- |
| macOS | Xcode with the [Metal toolchain](docs/setup.md#macos) |
| Linux (X11 or Wayland) | C/C++ compiler, pkg-config, fontconfig, Wayland, and xkbcommon-x11 development libraries |
| Windows | MSVC Rust toolchain, Visual Studio C++ build tools, and Windows SDK |

Windows builds do not require the Npcap SDK or import library.

#### Build and launch

```sh
git clone https://github.com/shellrow/nexray.git
cd nexray
cargo build --locked --release --package nexray
cargo run --locked --release
```

The executable is `target/release/nexray` on macOS and Linux or
`target/release/nexray.exe` on Windows. For a development build, run
`cargo run --locked`.

## Usage

### Inspect and filter packets

1. Open a capture file. Nexray selects the first packet. In the packet list,
   use Up, Down, Home, End, Page Up, or Page Down. Hold Shift to extend a selection.
2. Expand a protocol in **Packet details** and choose a field to highlight its
   bytes. Click a hex or ASCII byte to reveal the corresponding field.
   **Copy Field** copies the highlighted bytes as hex. **Copy Hex** and
   **Copy ASCII** copy the entire captured packet.
3. Enter a display filter and press Enter or choose **Apply**. **History**
   reapplies a recent filter. Esc restores the applied expression. The × next
   to **Apply** clears the filter.
4. Search the displayed rows with Cmd+F on macOS or Ctrl+F on Linux and Windows.
   Search ignores case and checks all packet columns. Enter finds the next
   match and Shift+Enter finds the previous one.

These filters match 160, 282, and 22 packets respectively in the sample capture.

```text
tcp.dst_port == 80
udp && frame.len > 80
dns && dns.qname == "api.example.com"
```

F1 opens the supported fields and syntax. Nexray's filter language differs from
Wireshark's display-filter language.

Use the time selector beside the search box to switch between **Relative**,
**Delta** (time since the previous displayed packet), **Local**, and **UTC**.
**Settings** controls the theme, inspector height, packet column scale, and
defaults for the next live capture.

### Analyze a session

**Conversations** and **Endpoints** show session-wide counts. Select a row in
**Conversations** to replace the display filter and return to **Packets**.
In **Statistics**, apply a filter to enable **Displayed Packets**. Choose
**All Packets** to see session totals, including packets evicted during live
capture. Byte totals and size distributions use original packet lengths.

### Capture live traffic

Select an interface and choose **Start Capture**. To start from the command
line, use the path to the Nexray executable if it is not on your `PATH`.
Replace `INTERFACE_NAME` with the identifier shown in the status bar after
selecting a supported interface. This can differ from its display name.

```sh
nexray --interface "INTERFACE_NAME" --capture
```

`--interface` alone selects the interface without starting capture.
`--capture` starts capture on the selected interface, defaulting to the first
supported interface if no name is given. Use `--no-promiscuous` to start
with promiscuous mode off for this launch.
Live options cannot be combined with a capture-file argument. Capture only
traffic you are authorized to inspect.

Use **Interfaces** to return to interface selection. This stops a running
capture and keeps the current session in memory. **Return to Capture** reopens
that session for analysis or saving. Select an interface and choose
**Start Capture** to begin a new session. Nexray asks for confirmation before
replacing unsaved live packets.

### Save and recover sessions

**File → Save Capture** reuses a destination when its extension matches the
capture format. To keep the original intact, choose **File → Save Capture As…**
and select a different path. Nexray detects the input format by content and
can open `.cap` files. Save and export filenames must end in `.pcapng` or
`.pcap`. Choose `.pcapng` to preserve interface descriptions, timestamp
precision, and packet options. Saving as `.pcap` loses pcapng metadata.

A full save includes packets retained at the time of the snapshot. Displayed and
selected packets can be exported separately. Stop capture before saving to
include packets still being processed. Evicted packets are absent from exports.

After an interruption, launch Nexray without opening a file or starting capture.
If recovery data is available, choose **Recover** on the **Capture interfaces**
screen. Recovery stores the beginning of a live session, up to 256 MiB.
Save recovered packets to a separate file. A full save can remove the original
recovery file. See [data handling](docs/security.md#recovery-and-saving) for
storage locations and cleanup rules.

## Limitations

- Only Ethernet link-layer captures are supported. macOS and Windows loopback
  and raw-IP tunnels are unavailable; Linux supports loopback but not raw-IP
  point-to-point tunnels. Monitor-mode Wi-Fi frames are not supported.
- Kernel capture filters, packet injection, IP reassembly, and TCP stream
  reassembly are not implemented. Snapshot truncation happens in the application.
- Import fails if the estimated memory for packet records and payloads exceeds
  512 MiB. Split the capture into smaller files in that case. Live retention
  can be unlimited or capped by bytes or packet count. Total memory use can
  exceed these limits.
- Analysis tracks up to 65,536 conversations, 65,536 endpoints, and 4,096
  adaptive time buckets. If retention evicts matching packets and displayed
  statistics expire, stop capture and reapply the filter.
- Pcapng Simple Packet Blocks and obsolete Packet Blocks are rejected. Unknown
  non-packet blocks and section options are not retained on export.
- Live checksum mismatches are indeterminate because capture offload may apply.
  Transport checksums on fragmented packets and IPv6 extension-header chains
  are omitted. ARP address decoding supports Ethernet/IPv4; DNS question filters
  support the first uncompressed question.

## License

Apache-2.0. See [LICENSE](LICENSE).
