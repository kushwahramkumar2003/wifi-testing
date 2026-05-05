# 🔭 Module 08 — Advanced Network Reconnaissance

> **Priority**: 🟡 MEDIUM  
> **Depends on**: `01_architecture.md`  
> **Files**: `netrecon/commands/scan.py`, `netrecon/core/scanner.py` (extended)  
> **Commands**: `netrecon scan`

---

## 🎯 Overview

Deep network reconnaissance beyond basic ARP scan and port scan:
- **Nmap integration** — full OS/service fingerprinting
- **Masscan** — ultra-fast port sweeper
- **Service Banner Grabbing** — identify services and versions
- **Passive OS Fingerprinting** — from TCP SYN packets (no active scan)
- **Network Topology Mapping** — traceroute, gateway analysis
- **Vulnerability Cross-Referencing** — match service versions to known CVEs
- **WiFi Environment Mapping** — RF map of APs, channels, signal strengths

---

## ⚠️ Educational Disclaimer
> Port scanning and OS fingerprinting can trigger IDS/IPS and may be illegal on unauthorized networks.

---

## 📋 Checklist

### Nmap Wrapper (`netrecon/core/scanner.py` extended)
- [x] Install `python-nmap` and wrap via `nmap.PortScanner()`
- [ ] Scan profiles (preset `-sV -O` argument sets):
  - [x] `quick` — `-T4 -F` (top 100 ports, fast)
  - [x] `full` — `-T4 -p 1-65535 -sV` (all ports, version detect)
  - [x] `stealth` — `-sS -T2 -f` (SYN scan, fragmented, slow/quiet)
  - [x] `aggressive` — `-A -T4` (OS detect + scripts + traceroute)
  - [x] `vuln` — `--script vuln` (NSE vulnerability scripts)
  - [x] `custom` — user-supplied Nmap args
- [ ] Parse nmap XML output into structured dict
- [x] Show results in Rich table: host, port, state, service, version, OS
- [ ] Save raw XML + parsed JSON to `output/sessions/<id>/nmap_<target>.json`

### Masscan Integration
- [ ] Wrap `masscan -p1-65535 <target> --rate=10000 -oJ output.json`
- [ ] Parse JSON output into port list
- [ ] Use masscan to discover open ports first → feed to nmap for targeted version scan
- [ ] Configurable rate (`--rate`): slow (1000), medium (10000), fast (100000)

### Service Banner Grabber
- [x] Pure Python TCP connect + read banner (no nmap)
- [ ] Common services to banner-grab:
  - [x] HTTP (80, 8080, 8443) — grab Server header
  - [x] HTTPS (443) — grab cert info + Server header
  - [x] SSH (22) — grab SSH version string
  - [x] FTP (21) — grab FTP banner
  - [x] SMTP (25, 587) — grab SMTP greeting
  - [ ] RDP (3389) — detect RDP
  - [ ] SMB (445) — grab SMB version (via impacket)
  - [x] Telnet (23) — grab Telnet banner
  - [x] MySQL (3306), PostgreSQL (5432) — detect DB
  - [ ] MQTT (1883) — detect IoT broker
- [x] Timeout: 3s per connection
- [x] Show banners in Rich panel, color-coded by service type

### Passive OS Fingerprinting
- [ ] Sniff TCP SYN packets passively (no packets sent)
- [ ] Extract signature: TTL, window size, MSS, TCP options order
- [ ] Match against fingerprint DB (OS signatures):
  - [ ] Linux: TTL=64, Win=29200
  - [ ] Windows 10: TTL=128, Win=65535
  - [ ] iOS/macOS: TTL=64, Win=65535
  - [ ] Android: TTL=64, Win=65535, specific MSS
- [ ] Per-host: show guessed OS and confidence level
- [ ] Store in device profiles: `output/sessions/<id>/host_profiles.json`

### Network Topology Mapper
- [/] Run traceroute to gateway and multiple targets
- [x] Build hop-by-hop map: `attacker → hop1 → hop2 → target`
- [ ] Identify routers/L3 devices in path
- [ ] ASCII tree visualization in terminal
- [x] Detect NAT boundaries (private IP→public IP transitions)
- [ ] Identify MPLS or other routing protocols (TTL anomalies)

### CVE Cross-Referencing
- [ ] After banner/version detection, check against local CVE database
- [ ] Maintain offline JSON CVE cache for top 1000 services
- [ ] Query: `service_name + version → list[CVE]`
- [ ] Show: CVE ID, CVSS score, description, exploit URL
- [ ] Update cache with `netrecon scan update-cve-db`
- [ ] Optional: live NVD API query (requires internet)

### WiFi RF Environment Map (`netrecon/core/wifi_manager.py` extended)
- [/] Per-channel AP count and utilization visualization
- [ ] Signal strength map (RSSI histogram per AP)
- [x] Channel overlap analysis (2.4GHz: ch 1,6,11 non-overlapping)
- [/] Detect hidden networks, WEP/WPS anomalies
- [ ] Output: Rich bar chart of channels + heat-map style grid

### IoT Device Discovery
- [ ] Scan for IoT-specific ports: 1883 (MQTT), 5683 (CoAP), 8883 (MQTT-TLS), 502 (Modbus)
- [ ] Attempt MQTT connect → list topics (unauthenticated brokers)
- [ ] Flag IoT devices using default credentials (test admin:admin, admin:1234)
- [ ] Identify smart home hubs, cameras, printers, industrial controllers

### CLI Commands (`netrecon/commands/scan.py`)
- [/] `netrecon scan hosts -i eth0` — ARP scan + banner grab + OS fingerprint
- [ ] `netrecon scan ports <ip> --profile quick` — Nmap quick scan
- [ ] `netrecon scan ports <ip> --profile stealth` — stealth SYN scan
- [ ] `netrecon scan ports <ip> --profile vuln` — vulnerability scripts
- [ ] `netrecon scan ports <ip> --profile aggressive` — full fingerprint
- [ ] `netrecon scan sweep <subnet> --rate 50000` — Masscan sweep
- [x] `netrecon scan banner <ip> -p 21,22,80,443,8080` — banner grab
- [ ] `netrecon scan passive -i eth0 --duration 60` — passive OS fingerprint
- [/] `netrecon scan topology -i eth0` — network map
- [ ] `netrecon scan cve <ip>` — scan + CVE cross-ref
- [ ] `netrecon scan iot -i eth0` — IoT discovery
- [x] `netrecon scan wifi -i wlan0mon --map` — WiFi RF environment map
- [/] `netrecon scan all <subnet>` — full discovery pipeline

---

## 🔧 Implementation Notes

### Nmap Scan with python-nmap

```python
import nmap

class NmapScanner:
    def __init__(self):
        self.nm = nmap.PortScanner()

    def scan(self, target, profile="quick"):
        profiles = {
            "quick":      "-T4 -F",
            "full":       "-T4 -p 1-65535 -sV",
            "stealth":    "-sS -T2 -f",
            "aggressive": "-A -T4",
            "vuln":       "-T4 --script vuln",
        }
        args = profiles.get(profile, profile)
        self.nm.scan(hosts=target, arguments=args)
        return self._parse_results()

    def _parse_results(self):
        results = []
        for host in self.nm.all_hosts():
            for proto in self.nm[host].all_protocols():
                for port in self.nm[host][proto]:
                    info = self.nm[host][proto][port]
                    results.append({
                        "host": host,
                        "port": port,
                        "state": info["state"],
                        "service": info.get("name", ""),
                        "version": info.get("version", ""),
                    })
        return results
```

### Banner Grabber

```python
import socket

def grab_banner(ip, port, timeout=3):
    try:
        s = socket.socket()
        s.settimeout(timeout)
        s.connect((ip, port))
        # Send HTTP request for web ports
        if port in (80, 8080, 8443):
            s.send(b"HEAD / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n")
        banner = s.recv(1024).decode("utf-8", errors="ignore").strip()
        s.close()
        return banner
    except Exception:
        return None
```

---

## 🧪 Tests
- [x] Test Nmap profile argument mapping
- [x] Test banner grabber with mock socket
- [ ] Test OS fingerprint matching from known TCP signatures
- [ ] Test CVE lookup from local JSON cache
- [x] Test network topology parsing from traceroute output
