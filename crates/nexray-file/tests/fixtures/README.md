# Capture fixtures

`tcpdump-arp.pcap` was produced on 2026-09-14 by tcpdump 4.99.1
(Apple build 158), using libpcap 1.10.1:

```sh
tcpdump -r synthetic-source.pcap -w tcpdump-arp.pcap
tcpdump -nn -r tcpdump-arp.pcap
```

The input was generated locally: one Ethernet ARP request from locally
administered MAC 02:00:00:00:00:01, asking for documentation address 192.0.2.2
from 192.0.2.1, at Unix time 1.500000 seconds. No network traffic was captured.
This fixture is original project test data under the repository license.

`wireshark-arp.pcapng` and `wireshark-multi.pcapng` were generated on
2026-09-15 with Wireshark 4.6.4 tools from the original `arp.txt` hexdump:

```sh
TZ=UTC text2pcap -q -F pcapng -N nexray-fixture -t '%Y-%m-%d %H:%M:%S.%f' arp.txt wireshark-arp.pcapng
mergecap -I none -w wireshark-multi.pcapng wireshark-arp.pcapng wireshark-arp.pcapng
tshark -r wireshark-multi.pcapng -T fields -e frame.time_epoch -e frame.interface_name -e arp.src.proto_ipv4
```

Both merged packets have timestamp 1577836801.500000000, interface name
`nexray-fixture`, and source 192.0.2.1. The fixture has two distinct interfaces.
Tests verify interface/packet metadata through reader/writer and UI session
pipelines. Host hardware, OS information, and source-path comments were removed
from the pcapng metadata; packet bytes, timestamps, interface names, and tool
identifiers are unchanged. All fixtures are synthetic project data under the
repository license.
