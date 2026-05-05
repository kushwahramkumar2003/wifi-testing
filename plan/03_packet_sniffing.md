# 👁️ Module 03 — Packet Sniffing & Deep Inspection

> **Priority**: 🔴 HIGH  
> **Depends on**: `01_architecture.md`  
> **Files**: `netrecon/modules/packet_sniffer.py`, `netrecon/listeners/`  
> **Command**: `netrecon sniff`

---

## 🎯 Overview

A full-featured passive packet capture and deep-inspection engine. Goes beyond basic Scapy sniffing to support:
- Protocol-aware dissection (HTTP, DNS, FTP, SMTP, Telnet)
- Credential extraction from cleartext protocols
- Real-time live display in Rich/Textual panels
- PCAP file export and replay
- BPF filter support
- Statistics and protocol distribution

---

## ⚠️ Educational Disclaimer

> Only sniff networks you own or have explicit written authorization to test.  
> Capturing others' network traffic is illegal in most jurisdictions.

---

## 📋 Checklist

### Core Packet Sniffer (`netrecon/modules/packet_sniffer.py`)
- [x] Class `PacketSniffer` with:
  - [x] `__init__(interface, filter, output_file, max_packets)`
  - [x] `start()` / `stop()` / `pause()` / `resume()`
  - [x] `set_callback(fn)` — custom packet handler
  - [x] `get_stats() -> dict` — live statistics
  - [x] `export_pcap(path)` — save captured packets as pcap
- [x] Background thread model (non-blocking `sniff` call)
- [x] Thread-safe packet queue (`queue.Queue`)
- [x] BPF filter string support (pass to Scapy's `filter=` param)

### Protocol Dissectors (`netrecon/listeners/`)
- [ ] `netrecon/listeners/eth_listener.py` — Ethernet/ARP sniffer
- [ ] `netrecon/listeners/wifi_listener.py` — 802.11 frame sniffer (monitor mode)
- [x] `netrecon/listeners/pcap_writer.py` — PCAP write/read wrapper

### Protocol-Aware Parsers (inside `packet_sniffer.py`)
- [x] **HTTP parser** — extract: method, URL, Host, User-Agent, cookies, POST data
- [x] **DNS parser** — extract: query type, domain, response IPs
- [x] **FTP parser** — extract: USER/PASS credentials
- [x] **SMTP parser** — extract: AUTH credentials, FROM/TO addresses
- [x] **Telnet parser** — extract: login/password keystrokes
- [x] **ICMP parser** — detect ping sweeps and tunneling
- [x] **TLS/SSL parser** — extract: SNI hostname, cipher suite, certificate info
- [x] **DHCP parser** — extract: hostname, requested IP, MAC, client ID
- [x] **NBNS/mDNS parser** — extract: NetBIOS names, service announcements

### Credential Harvester (`netrecon/modules/credential_harvester.py`)
- [x] Attach to `PacketSniffer` as post-processor
- [x] Detect and log: HTTP Basic Auth, FTP/SMTP/Telnet cleartext credentials
- [x] Store harvested creds in `output/sessions/<id>/credentials.json`
- [x] Format: `{ "timestamp": "...", "protocol": "FTP", "src": "...", "user": "...", "pass": "..." }`
- [x] Deduplicate repeated captures of same credential
- [x] Alert in real-time via Rich `console.log` when credential found

### Live Display (`netrecon/commands/sniff.py`)
- [x] Real-time scrolling packet table using Rich `Live` + `Table`
- [x] Columns: `#`, `Time`, `Src IP`, `Dst IP`, `Proto`, `Length`, `Info`
- [x] Color coding by protocol (green=DNS, yellow=HTTP, red=credentials, blue=ICMP)
- [x] Summary panel: packets/sec, bytes/sec, top talkers, protocol breakdown
- [ ] Pause/resume with keyboard shortcut (press `p`)

### CLI Commands
- [x] `netrecon sniff live -i eth0` — live packet display
- [x] `netrecon sniff live -i wlan0mon -f "tcp port 80"` — BPF filter
- [x] `netrecon sniff capture -i eth0 -o output/capture.pcap -n 500` — save to pcap
- [x] `netrecon sniff replay -f output/capture.pcap` — replay pcap
- [x] `netrecon sniff creds -i eth0` — credential harvest mode (only show creds)
- [x] `netrecon sniff stats -i eth0` — protocol statistics only
- [x] `netrecon sniff dns -i eth0` — DNS-only monitor
- [ ] `netrecon sniff http -i eth0 --show-body` — HTTP with body

### Filters & Presets
- [x] Named filter presets in config:
  - `--preset web` → `"tcp port 80 or tcp port 443"`
  - `--preset dns` → `"udp port 53"`
  - `--preset ftp` → `"tcp port 21"`
  - `--preset credentials` → custom multi-protocol filter
- [ ] Save custom filters with `netrecon sniff save-filter --name myfilter --bpf "..."`

### Advanced Features
- [x] **Passive OS Fingerprinting**: Identify OS from TCP SYN packets (TTL, window size, options)
- [ ] **Device Profiling**: Track each discovered device — MAC, IP, hostname, OS, open ports
- [ ] **Anomaly Detection**: Flag unusual patterns (port scans, auth floods, ARP storms)
- [ ] **GeoIP lookup**: Optional IP → Country/City mapping using local MaxMind DB
- [ ] **Export to Wireshark**: Open captured PCAP directly in Wireshark via `xdg-open`

---

## 🔧 Implementation Notes

### Non-blocking Scapy Sniff Pattern

```python
from scapy.all import sniff, AsyncSniffer
import threading

class PacketSniffer:
    def __init__(self, interface, filter_str="", max_packets=0):
        self.interface = interface
        self.filter_str = filter_str
        self.max_packets = max_packets
        self._sniffer = None
        self._packets = []

    def start(self):
        self._sniffer = AsyncSniffer(
            iface=self.interface,
            filter=self.filter_str,
            prn=self._handle_packet,
            count=self.max_packets,
            store=True,
        )
        self._sniffer.start()

    def stop(self):
        if self._sniffer:
            self._sniffer.stop()
            return self._sniffer.results

    def _handle_packet(self, pkt):
        self._packets.append(pkt)
        # dispatch to parsers
        self._dispatch(pkt)

    def export_pcap(self, path: str):
        from scapy.all import wrpcap
        wrpcap(path, self._packets)
```

### HTTP Credential Detection

```python
from scapy.all import TCP, Raw
import base64

def parse_http(pkt):
    if pkt.haslayer(Raw) and pkt.haslayer(TCP):
        payload = pkt[Raw].load.decode("utf-8", errors="ignore")
        if "Authorization: Basic" in payload:
            encoded = payload.split("Authorization: Basic ")[1].split("\r\n")[0]
            decoded = base64.b64decode(encoded).decode()
            user, password = decoded.split(":", 1)
            return {"user": user, "password": password}
```

---

## 🧪 Tests (`tests/test_packet_sniffer.py`)
- [x] Test HTTP parser with synthetic packets (known payloads)
- [x] Test DNS parser with query/response packets
- [x] Test FTP credential extraction
- [x] Test PCAP export/import round-trip
- [x] Test BPF filter string passthrough
- [x] Mock `AsyncSniffer` to test without root/interface

---

## 📊 Expected Live Output

```
┌─────────────────────────────────────────────────────────────────┐
│ 📡 Packet Sniffer — wlan0 │ BPF: tcp port 80 │ 142 pkts/sec   │
├────┬──────────┬─────────────────┬─────────────────┬──────┬──────┤
│  # │  Time    │ Source          │ Destination     │ Proto│ Info │
├────┼──────────┼─────────────────┼─────────────────┼──────┼──────┤
│  1 │ 21:03:11 │ 192.168.1.5     │ 192.168.1.1     │ DNS  │ A?   │
│  2 │ 21:03:11 │ 192.168.1.1     │ 192.168.1.5     │ DNS  │ A=.. │
│  3 │ 21:03:12 │ 192.168.1.5     │ 142.250.80.46   │ HTTP │ GET  │
│  4 │ 21:03:12 │ 192.168.1.7     │ 192.168.1.1     │ FTP  │ USER │
│  5 │ 21:03:12 │ 192.168.1.7     │ 192.168.1.1     │ FTP  │ PASS │
├────┴──────────┴─────────────────┴─────────────────┴──────┴──────┤
│ 🔑 CREDENTIAL FOUND: FTP | 192.168.1.7 | admin:password123      │
└─────────────────────────────────────────────────────────────────┘
```
