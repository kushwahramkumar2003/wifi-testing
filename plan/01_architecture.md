# 🏗️ Module 01 — Core Architecture Refactor

> **Priority**: 🔴 CRITICAL — Complete before all other modules.

---

## 📋 Checklist

### Project Structure
- [x] Create new top-level `netrecon/modules/` directory for attack plugins
- [x] Create `netrecon/engines/` directory for low-level packet engines
- [x] Create `netrecon/listeners/` directory for passive listeners/sniffers
- [x] Create `netrecon/interceptors/` directory for MITM engines
- [x] Create `tests/` directory with `pytest` setup
- [x] Create `netrecon/profiles/` for attack profile configs (JSON)
- [x] Add `netrecon/db/` for SQLite session logging (using `sqlite3` or `tinydb`)

### Version Bump
- [x] Update `__init__.py` → `__version__ = "2.0.0"`
- [x] Update `setup.py` with new dependencies
- [x] Update `requirements.txt` with full v2.0 dependency list

### Configuration System
- [x] Extend `config.json` with v2.0 fields (see schema below)
- [x] Create `netrecon/config_manager.py` — loads, validates, merges config
- [x] Support per-module config overrides via CLI flags
- [x] Add `.env` support for sensitive fields (API keys, paths)

### Session Management
- [x] Refactor `netrecon/core/session.py` — add `AttackSession` class
- [x] Track: target IP/MAC, attack type, timestamps, results, output files
- [x] Serialize sessions to JSON in `output/sessions/`
- [x] Add session resume functionality (resume interrupted attacks)

### Logging System
- [x] Add `netrecon/utils/logger.py` — structured logger using `rich.logging`
- [/] Log levels: DEBUG, INFO, SUCCESS, WARNING, ERROR, CRITICAL
- [x] Write logs to `output/logs/netrecon-<date>.log`
- [ ] Optional: colorized real-time log streaming in TUI

### Plugin/Module Registry
- [x] Create `netrecon/registry.py` — central module registry
- [x] Each module registers: name, description, category, required_root, dependencies
- [x] Auto-discover modules in `netrecon/modules/` at startup
- [x] Dependency check on module load (check system tools available)

### Dependency Checker Upgrade
- [x] Expand `utils check` to verify ALL v2.0 tools
- [/] New tools to check: `hcxdumptool`, `hcxtools`, `hostapd`, `dnsmasq`,
      `mitmproxy`, `iptables`, `nmap`, `masscan`, `mdk4`, `netdiscover`,
      `tcpdump`, `ettercap`, `bettercap`
- [x] Auto-suggest install commands for missing tools per distro (apt/pacman/yum)
- [x] Show version info for each detected tool

### Testing Infrastructure
- [x] Set up `pytest` with `pytest-mock` and `pytest-cov`
- [x] Add `conftest.py` with mock Scapy and subprocess fixtures
- [x] Write basic smoke tests for all existing commands
- [ ] Add CI-friendly test mode that skips root-required tests

---

## 📁 Target Directory Structure (v2.0)

```
wifi-testing/
├── plan/                    ← This planning directory
├── netrecon/
│   ├── __init__.py          (v2.0.0)
│   ├── main.py              (updated command groups)
│   ├── registry.py          (NEW - module auto-discovery)
│   ├── config_manager.py    (NEW - config loader/validator)
│   │
│   ├── commands/            (CLI entry points - Typer)
│   │   ├── recon.py
│   │   ├── wifi.py
│   │   ├── crack.py
│   │   ├── stress.py
│   │   ├── utils.py
│   │   ├── mitm.py          (NEW)
│   │   ├── spoof.py         (NEW)
│   │   ├── sniff.py         (NEW)
│   │   └── scan.py          (NEW - advanced scanning)
│   │
│   ├── core/                (Business logic)
│   │   ├── scanner.py
│   │   ├── wifi_manager.py
│   │   ├── deauth.py
│   │   ├── handshake.py
│   │   ├── cracker.py
│   │   └── stress_engine.py
│   │
│   ├── modules/             (NEW - attack plugin modules)
│   │   ├── __init__.py
│   │   ├── arp_spoofer.py
│   │   ├── dns_spoofer.py
│   │   ├── mac_spoofer.py
│   │   ├── packet_sniffer.py
│   │   ├── evil_twin.py
│   │   ├── captive_portal.py
│   │   ├── ssl_stripper.py
│   │   ├── dhcp_starver.py
│   │   ├── pmkid_attacker.py
│   │   ├── karma_attacker.py
│   │   ├── tcp_hijacker.py
│   │   └── credential_harvester.py
│   │
│   ├── engines/             (NEW - raw packet engines)
│   │   ├── __init__.py
│   │   ├── scapy_engine.py  (Scapy-based packet forge/send)
│   │   ├── raw_socket.py    (Raw socket fallback)
│   │   └── netfilter.py     (Netfilterqueue integration)
│   │
│   ├── listeners/           (NEW - passive capture)
│   │   ├── __init__.py
│   │   ├── wifi_listener.py
│   │   ├── eth_listener.py
│   │   └── pcap_writer.py
│   │
│   ├── interceptors/        (NEW - MITM layer)
│   │   ├── __init__.py
│   │   ├── http_interceptor.py
│   │   ├── https_interceptor.py
│   │   └── traffic_redirector.py
│   │
│   ├── utils/               (Shared utilities)
│   │   ├── console.py
│   │   ├── root_check.py
│   │   ├── interface.py
│   │   ├── validators.py
│   │   ├── mac_changer.py
│   │   ├── reporter.py
│   │   └── logger.py        (NEW)
│   │
│   └── db/                  (NEW - session DB)
│       ├── __init__.py
│       ├── models.py
│       └── session_store.py
│
├── tests/                   (NEW - pytest suite)
│   ├── conftest.py
│   ├── test_scanner.py
│   ├── test_arp_spoofer.py
│   └── ...
│
├── output/
│   ├── captures/            (pcap files)
│   ├── sessions/            (JSON session logs)
│   ├── logs/                (application logs)
│   └── reports/             (HTML/PDF reports)
│
├── wordlists/
├── config.json              (extended)
├── requirements.txt         (updated)
└── setup.py                 (updated)
```

---

## 📄 Config Schema (v2.0)

```json
{
  "version": "2.0",
  "interface": "wlan0",
  "output_dir": "output",
  "log_level": "INFO",
  "auto_cleanup": true,
  "modules": {
    "arp_spoof": { "enabled": true, "interval": 2 },
    "dns_spoof": { "enabled": true, "domains": {} },
    "packet_sniff": { "enabled": true, "filter": "", "max_packets": 1000 },
    "evil_twin": {
      "enabled": true,
      "ssid": "",
      "channel": 6,
      "captive_portal": true,
      "portal_template": "default"
    },
    "pmkid": { "enabled": true, "timeout": 60 },
    "ssl_strip": { "enabled": false }
  },
  "cracking": {
    "wordlist_dir": "wordlists",
    "hashcat_rules": [],
    "gpu_enabled": false
  },
  "reporting": {
    "format": ["html", "json"],
    "auto_open": false
  }
}
```

---

## 📦 Requirements v2.0

```txt
# Existing
typer[all]>=0.9.0
rich>=13.0.0
scapy>=2.5.0
psutil>=5.9.0

# New v2.0
textual>=0.47.0
mitmproxy>=10.0.0
python-nmap>=0.7.1
netfilterqueue>=1.1.0
pyshark>=0.6
impacket>=0.11.0
dpkt>=1.9.8
jinja2>=3.1.0
tinydb>=4.8.0
python-dotenv>=1.0.0
cryptography>=41.0.0
requests>=2.31.0
colorama>=0.4.6
pytest>=7.4.0
pytest-mock>=3.11.0
pytest-cov>=4.1.0
```

---

## ✅ Acceptance Criteria

- `netrecon --help` shows all new command groups (mitm, spoof, sniff, scan)
- `netrecon utils check` verifies all v2.0 tool dependencies
- All existing tests pass
- Plugin registry loads all modules without errors
- Config validation rejects malformed `config.json` with clear error messages
