# ⚡ Module 09 — DoS, Flooding & Jamming Attacks

> **Priority**: 🟡 MEDIUM  
> **Depends on**: `01_architecture.md`, `03_packet_sniffing.md`  
> **Files**: `netrecon/core/stress_engine.py` (extended), `netrecon/modules/dhcp_starver.py`  
> **Commands**: `netrecon stress`, `netrecon dos`

---

## 🎯 Overview

Comprehensive denial-of-service and network flooding attack modules:
- **Deauth Flood** — disconnect clients from WiFi (already exists, enhance)
- **Beacon Flood** — pollute WiFi scan list with fake SSIDs
- **DHCP Starvation** — exhaust DHCP pool
- **ARP Storm** — flood Layer 2 with ARP broadcasts
- **TCP SYN Flood** — exhaust server connection table
- **UDP Flood** — high-volume UDP packet flood
- **ICMP Flood** — ping-of-death / smurf variants
- **WiFi Jamming simulation** — management frame DoS

---

## ⚠️ Educational Disclaimer
> DoS attacks are illegal against unauthorized systems. Only use in isolated lab environments or authorized tests. All attacks here are layer 2-4 only — no amplification attacks included.

---

## 📋 Checklist

### Deauth Flood — Upgrade (already in `stress_engine.py`)
- [x] Add `--channel-hop`: scan all channels and deauth on each
- [x] Add `--target-client <MAC>`: deauth a specific client only
- [x] Add `--reason-code <N>`: choose IEEE 802.11 reason code (1-45)
- [x] Add `--rate <pps>`: configurable packets per second
- [x] Add live counter: deauth sent / clients still connected
- [x] Add Protected Management Frame (PMF) detection warning
  - [x] If AP has 802.11w enabled, deauth will be ignored — notify user

### Beacon Flood — Upgrade (already exists)
- [x] Generate random SSIDs from word lists for more realistic flood
- [x] Add `--ssid-list <file>`: flood with SSIDs from file
- [x] Add `--encryption <type>`: advertise beacons as WPA2/WEP/Open
- [x] Add `--mimic-real`: clone real AP SSID+BSSID combos (confuse clients)
- [x] Live display: beacons sent per second, unique SSIDs broadcasted

### DHCP Starvation (`netrecon/modules/dhcp_starver.py`)
- [x] `DHCPStarver.run(interface, count, rate)` — flood with random MACs
- [x] Progress bar: % pool estimated exhausted (based on count vs typical /24 = 254 IPs)
- [x] Optional: follow up with rogue DHCP server (`--rogue-server`)
- [x] Detect when real DHCP stops responding (pool full) → alert

### ARP Storm
- [x] Broadcast ARP requests for every IP in subnet
- [x] Overwhelm Layer 2 switch ARP tables → cause MAC flooding
- [x] Use random source MACs to trigger MAC table overflow (CAM overflow)
- [x] Rate control: `--rate <pps>` (default: 1000 pps)
- [x] **CAM Table Overflow**: flood switch with unique source MACs → switch degrades to hub

### TCP SYN Flood (`netrecon/core/stress_engine.py` extended)
- [x] Craft TCP SYN packets with random source IPs and ports
- [x] Target: specific IP:port combination
- [x] Control rate: `--rate <pps>`
- [x] Show: SYN packets sent, estimated half-open connections
- [x] **Note**: requires raw socket + `IP(src=RandIP())` in Scapy

### UDP Flood
- [x] Send high-volume UDP datagrams to target IP:port
- [x] Random payload size (configurable: `--payload-size 64-1400`)
- [x] Random source ports
- [x] Target any UDP service: DNS (53), NTP (123), gaming ports, etc.
- [x] Rate display: Mbps sent

### ICMP Flood
- [x] Craft ICMP Echo Request packets with large payload
- [x] Flood target at configurable rate
- [x] `--size <bytes>`: packet size (default 1400)
- [x] Detect fragmentation threshold automatically

### Fragmentation Attack
- [x] Send IP fragments that don't reassemble (overlap, gap, wrong offset)
- [x] Target: fragmentation reassembly buffer exhaustion
- [x] Implement Teardrop-style fragment overlap (for legacy systems)

### WiFi Management Frame DoS
- [x] Craft and send repeated Authentication frames to AP → exhaust auth table
- [x] Craft Association floods to AP
- [x] Send CTS-to-Self frames to monopolize RF medium (virtual jamming)
- [x] Replay captured management frames at high rate

### Rate-Limited Stress Testing (Legitimate Use)
- [x] `netrecon stress bandwidth -t <ip> --rate 10Mbps` — controlled bandwidth test
- [x] `netrecon stress latency -t <ip> --duration 60` — ping latency stress
- [x] `netrecon stress concurrent -t <ip> -p 80 --connections 500` — TCP connection storm
- [x] Track: latency, jitter, packet loss, throughput — display in live panel

### Live Metrics Display
- [x] Real-time Rich `Live` display showing:
  - [x] Attack type + target
  - [x] Packets/sec sent (rolling 1s average)
  - [x] Total packets sent
  - [x] Estimated impact (% pool used for DHCP, etc.)
  - [x] Duration elapsed
  - [x] Stop with `Ctrl+C` → print final summary

### CLI Commands
- [x] `netrecon stress deauth -b AA:BB:CC -i wlan0mon --rate 100` — deauth flood
- [x] `netrecon stress deauth -b AA:BB:CC -c AA:BB:CC:DD:EE:FF` — target single client
- [x] `netrecon stress beacon -i wlan0mon -n 100 --ssid-list wordlists/ssids.txt`
- [x] `netrecon stress dhcp -i eth0 --count 500 --rate 50` — DHCP starvation
- [x] `netrecon stress arp -i eth0 --subnet 192.168.1.0/24` — ARP storm
- [x] `netrecon stress syn -t 192.168.1.1 -p 80 --rate 1000` — SYN flood
- [x] `netrecon stress udp -t 192.168.1.1 -p 53 --rate 5000` — UDP flood
- [x] `netrecon stress icmp -t 192.168.1.1 --size 1400 --rate 500` — ICMP flood
- [x] `netrecon stress wifi-auth-flood -b AA:BB:CC:DD -i wlan0mon` — auth flood
- [x] `netrecon stress bandwidth -t 192.168.1.1 --rate 10Mbps` — bandwidth test

---

## 🔧 Implementation Notes

### SYN Flood with Scapy

```python
from scapy.all import IP, TCP, send, RandIP, RandShort

def syn_flood(target_ip, target_port, rate=1000):
    pkt = IP(dst=target_ip, src=RandIP()) / TCP(
        sport=RandShort(), dport=target_port,
        flags="S", seq=0
    )
    send(pkt, loop=1, inter=1/rate, verbose=False)
```

### Live Metrics Panel (Rich)

```python
from rich.live import Live
from rich.table import Table
from rich.panel import Panel
import time

def live_flood_display(attacker_fn, attack_name, target):
    sent = 0
    start = time.time()
    
    with Live(auto_refresh=True, refresh_per_second=4) as live:
        while True:
            batch = attacker_fn()  # returns pkts sent in this batch
            sent += batch
            elapsed = time.time() - start
            pps = sent / elapsed if elapsed > 0 else 0
            
            table = Table(title=f"⚡ {attack_name} | Target: {target}")
            table.add_column("Metric", style="cyan")
            table.add_column("Value", style="bold green")
            table.add_row("Packets Sent", f"{sent:,}")
            table.add_row("Rate", f"{pps:.0f} pkt/s")
            table.add_row("Elapsed", f"{elapsed:.1f}s")
            live.update(Panel(table))
```

---

## 🧪 Tests
- [x] Test SYN flood packet crafting (flags="S", random src)
- [x] Test DHCP starvation packet structure
- [x] Test ARP storm packet count and rate
- [x] Test deauth reason code injection
- [x] Test live display updates without crash (mock attacker_fn)
