# ⚡ NetRecon — WiFi & Network Security Testing CLI

A unified command-line toolkit for local network and WiFi security testing, built as a semester project for **WiFi Security** coursework.

NetRecon wraps professional security tools (aircrack-ng, hashcat, scapy) into a single, beautiful, interactive terminal application.

---

## 🚀 Quick Start

```bash
# Install dependencies
pip install -e .

# Verify installation
netrecon --help

# Check all tool dependencies
sudo netrecon utils check

# Enable monitor mode
sudo netrecon wifi monitor -i wlan0

# Scan local network
sudo netrecon recon scan -i wlan0

# Scan WiFi networks
sudo netrecon recon wifi -i wlan0mon
```

---

## 📋 Features

### 🔍 Recon — Network Reconnaissance
| Command | Description |
|---------|-------------|
| `netrecon recon scan` | ARP scan to discover all devices on local network |
| `netrecon recon ports <ip>` | TCP SYN port scan on a target IP |
| `netrecon recon wifi` | Scan all nearby WiFi networks |
| `netrecon recon info` | Show interface info, IP, MAC, gateway |

### 📡 WiFi — Wireless Attacks
| Command | Description |
|---------|-------------|
| `netrecon wifi monitor` | Enable/disable monitor mode |
| `netrecon wifi deauth` | Send deauth frames to disconnect clients |
| `netrecon wifi capture` | Capture WPA handshake |
| `netrecon wifi channel` | Set interface channel |
| `netrecon wifi clients` | List clients on an AP |

### 🔓 Crack — Password Cracking
| Command | Description |
|---------|-------------|
| `netrecon crack wpa` | Crack WPA handshake with aircrack-ng |
| `netrecon crack hash` | Crack hashes with hashcat |
| `netrecon crack types` | Show hashcat hash type reference |
| `netrecon crack wordlist` | Manage/download wordlists |

### ⚡ Stress — Network Load Testing
| Command | Description |
|---------|-------------|
| `netrecon stress deauth` | Broadcast deauth flood on a channel |
| `netrecon stress beacon` | Create fake WiFi networks (beacon flood) |
| `netrecon stress arp` | ARP request flood |

### 🛠 Utils — Utilities
| Command | Description |
|---------|-------------|
| `netrecon utils interfaces` | List all network interfaces |
| `netrecon utils mac` | Change/randomize MAC address |
| `netrecon utils check` | Verify all tool dependencies |
| `netrecon utils report` | List saved reports |

---

## 🏗 Architecture

```
netrecon/
├── main.py              # Entry point, command groups
├── commands/            # CLI command modules (Typer)
│   ├── recon.py         # Recon subcommands
│   ├── wifi.py          # WiFi subcommands
│   ├── crack.py         # Cracking subcommands
│   ├── stress.py        # Stress test subcommands
│   └── utils.py         # Utility subcommands
├── core/                # Business logic
│   ├── scanner.py       # ARP/port scanning (Scapy)
│   ├── wifi_manager.py  # Monitor mode, scanning (aircrack-ng)
│   ├── deauth.py        # Deauth frames (Scapy)
│   ├── handshake.py     # Handshake capture orchestration
│   ├── cracker.py       # aircrack-ng / hashcat wrappers
│   └── stress_engine.py # Flood attack engines
└── utils/               # Shared utilities
    ├── console.py       # Rich console + theme
    ├── root_check.py    # Root privilege checker
    ├── interface.py     # Interface helpers
    ├── validators.py    # Input validation
    ├── mac_changer.py   # MAC manipulation
    └── reporter.py      # Report generation
```

---

## 📦 Requirements

### System Tools
- **aircrack-ng** suite (airmon-ng, airodump-ng, aireplay-ng)
- **hashcat** (GPU-accelerated hash cracking)
- **iw** / **iwconfig** (wireless interface management)
- **Monitor mode compatible WiFi dongle**

### Python Packages
- Python 3.9+
- typer, rich, scapy, psutil

---

## ⚠️ Legal Disclaimer

**This tool is designed for authorized security testing only.** Only use it on networks you own or have explicit written permission to test. Unauthorized access to computer networks is illegal and punishable by law.

This is an **educational project** for WiFi Security coursework.

---

## 📝 Example Workflows

### Full WiFi Penetration Test
```bash
# 1. Check dependencies
sudo netrecon utils check

# 2. Enable monitor mode
sudo netrecon wifi monitor -i wlan0

# 3. Scan for WiFi networks
sudo netrecon recon wifi -i wlan0mon --save

# 4. Find clients on target AP
sudo netrecon wifi clients -a AA:BB:CC:DD:EE:FF -c 6 -i wlan0mon

# 5. Capture handshake (with auto-deauth)
sudo netrecon wifi capture -a AA:BB:CC:DD:EE:FF -c 6 -i wlan0mon

# 6. Crack the handshake
sudo netrecon crack wpa -c output/handshake_AABBCCDDEEFF-01.cap -w wordlists/rockyou.txt

# 7. Disable monitor mode
sudo netrecon wifi monitor -i wlan0mon --off
```

### Network Discovery
```bash
# Scan local network
sudo netrecon recon scan --save

# Scan ports on a target
sudo netrecon recon ports 192.168.1.1 -p 1-1000 --save
```

---

**Built with** 🐍 Python · 🎨 Rich · ⌨️ Typer · 📡 Scapy · 🔐 Aircrack-ng
