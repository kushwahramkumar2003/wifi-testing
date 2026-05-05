# 🔥 NetRecon v2.0 — Master Plan Index

> **For AI Agents**: Read this file first. Each sub-plan is self-contained with a checklist. Work through modules in the **Priority Order** listed below. All files use `[ ]` / `[x]` / `[/]` checklist notation so progress can be tracked incrementally.

---

## 📁 Plan Structure

| File | Module | Priority | Status |
|------|--------|----------|--------|
| [01_architecture.md](./01_architecture.md) | Core Architecture Refactor | 🔴 CRITICAL | `[/]` |
| [02_mac_spoofing.md](./02_mac_spoofing.md) | MAC Spoofing & Identity | 🔴 HIGH | `[ ]` |
| [03_packet_sniffing.md](./03_packet_sniffing.md) | Packet Sniffing & Analysis | 🔴 HIGH | `[ ]` |
| [04_mitm_attacks.md](./04_mitm_attacks.md) | MITM & Traffic Interception | 🔴 HIGH | `[ ]` |
| [05_evil_twin.md](./05_evil_twin.md) | Evil Twin & Rogue AP | 🔴 HIGH | `[ ]` |
| [06_host_spoofing.md](./06_host_spoofing.md) | ARP/DNS/Host Spoofing | 🔴 HIGH | `[ ]` |
| [07_wifi_attacks.md](./07_wifi_attacks.md) | Advanced WiFi Attacks | 🟡 MEDIUM | `[ ]` |
| [08_network_recon.md](./08_network_recon.md) | Advanced Network Recon | 🟡 MEDIUM | `[/]` |
| [09_dos_flooding.md](./09_dos_flooding.md) | DoS & Flooding Attacks | 🟡 MEDIUM | `[ ]` |
| [10_wpa_cracking.md](./10_wpa_cracking.md) | Advanced WPA/WPA3 Cracking | 🟡 MEDIUM | `[ ]` |
| [11_reporting.md](./11_reporting.md) | Reporting & Visualization | 🟢 LOW | `[/]` |
| [12_tui_dashboard.md](./12_tui_dashboard.md) | TUI Hacker Dashboard | 🟢 LOW | `[/]` |
| [13_plugin_system.md](./13_plugin_system.md) | Plugin & Module System | 🟢 LOW | `[ ]` |

---

## 🎯 Project Vision

Transform **NetRecon** from a WiFi-focused CLI into a **full-spectrum ethical hacking toolkit** covering:

- Layer 2 attacks (ARP, MAC, Ethernet spoofing)
- Layer 3 attacks (IP spoofing, ICMP redirect, routing attacks)
- Layer 4 attacks (TCP session hijacking, UDP flooding)
- Layer 7 attacks (DNS spoofing, HTTP interception, SSL stripping)
- WiFi-specific (Evil Twin, PMKID, WPA3 Dragonblood, KARMA)
- Passive recon (Packet capture, fingerprinting, credential harvesting)

---

## ⚙️ Technology Stack (v2.0)

```
Core:         Python 3.11+, Scapy 2.5+, Typer, Rich, Textual
WiFi:         aircrack-ng, hostapd, dnsmasq, hcxtools, mdk4
MITM:         mitmproxy (Python API), netfilterqueue, iptables
Recon:        nmap (python-nmap), masscan, netdiscover
Sniffing:     pyshark, dpkt, impacket
Cracking:     hashcat, john, hcxtools
Reporting:    Jinja2 HTML reports, JSON/CSV export
```

---

## 🚦 Execution Rules for AI Agents

1. **Work one module at a time** — complete all checklist items before moving to the next
2. **Never skip architecture** — complete `01_architecture.md` first
3. **Test after each module** — add unit tests in `tests/` directory
4. **Update this README** — mark module status `[/]` (in progress) or `[x]` (done)
5. **All attacks require disclaimer** — every module must have `⚠️ Educational/Authorized use only`

---

## ⚠️ Legal Disclaimer

**NetRecon v2.0 is strictly an educational and authorized penetration testing framework.**  
Only use against networks/systems you own or have explicit written permission to test.  
Unauthorized use is illegal under the Computer Fraud and Abuse Act (CFAA), IT Act, and equivalent laws worldwide.
