# 👿 Module 05 — Evil Twin & Rogue Access Point

> **Priority**: 🔴 HIGH  
> **Depends on**: `01_architecture.md`, `02_mac_spoofing.md`  
> **Files**: `netrecon/modules/evil_twin.py`, `netrecon/modules/captive_portal.py`  
> **Command**: `netrecon wifi evil-twin`

---

## 🎯 Overview

The Evil Twin attack creates a rogue Access Point that mimics a legitimate network to lure clients into connecting and exposing credentials or traffic. This module implements:
- Rogue AP creation (via `hostapd`)
- Deauth flood to force victim reconnection to rogue AP
- Captive portal to harvest credentials
- KARMA attack (respond to all probe requests)
- WPA3 Downgrade Attack (force WPA2 handshake capture)
- SSID Confusion Attack (CVE-2023-52424)

---

## ⚠️ Educational Disclaimer

> Evil Twin attacks are illegal without authorization. Only use in controlled lab environments or against networks you own. This is for academic study of WiFi security vulnerabilities only.

---

## 📋 Checklist

### Rogue AP Engine (`netrecon/modules/evil_twin.py`)
- [x] Class `EvilTwinAP` with:
  - [x] `__init__(ssid, bssid, channel, interface, security="open")`
  - [x] `start()` — launch `hostapd` subprocess with generated config
  - [x] `stop()` — terminate `hostapd`, clean up DHCP/DNS
  - [x] `generate_hostapd_config() -> str` — write `hostapd.conf`
  - [x] `clone_target(bssid: str)` — copy SSID/BSSID/channel from scan result
- [x] Support AP modes: Open, WPA2-PSK
- [x] Write `hostapd.conf` to `/tmp/netrecon_hostapd.conf`
- [x] Monitor `hostapd` stdout for client connection events
- [x] Log connected clients in real-time

### Hostapd Config Generator
- [x] Generate `hostapd.conf` from Python template:
  ```
  interface={iface}
  driver=nl80211
  ssid={ssid}
  hw_mode=g
  channel={channel}
  macaddr_acl=0
  auth_algs=1
  ignore_broadcast_ssid=0
  ```
- [x] For WPA2: add `wpa=2`, `wpa_passphrase`, `wpa_key_mgmt=WPA-PSK`, `rsn_pairwise=CCMP`
- [x] For Open+RADIUS: Enterprise mode with `hostapd-wpe`

### DHCP Server Integration
- [x] Start `dnsmasq` as DHCP server on rogue AP interface
- [x] DHCP range: `192.168.100.10 - 192.168.100.200`
- [x] Gateway: attacker machine (`192.168.100.1`)
- [x] DNS: attacker machine (for DNS spoofing / captive portal)
- [x] Write `dnsmasq.conf` to `/tmp/netrecon_dnsmasq.conf`
- [x] Assign static IPs to IP ranges dynamically

### Captive Portal (`netrecon/modules/captive_portal.py`)
- [x] Launch simple HTTP server (Flask) on port 80
- [x] All DNS queries → attacker IP (via dnsmasq `address=/#/192.168.100.1`)
- [x] Redirect all HTTP requests to captive portal page
- [x] Portal templates (selectable):
  - [x] `default` — generic "Free WiFi Login" page
  - [x] `hotel` — hotel WiFi login clone
  - [x] `coffee` — coffee shop WiFi page  
  - [x] `isp` — ISP portal look
  - [x] `custom` — user-supplied HTML
- [x] Capture submitted credentials (username/password/email from form POST)
- [x] Store harvested creds in `output/sessions/<id>/portal_creds.json`
- [x] Show real-time credential log in TUI panel

### Portal HTML Templates (`netrecon/data/portal_templates/`)
- [x] `default.html` — clean generic WiFi login form
- [x] `hotel.html` — hotel-themed with logo placeholder
- [x] `coffee.html` — cafe-themed portal
- [x] Each template: captures `username`, `password`, `email`
- [x] Redirect to real site after credential submission (to avoid suspicion)

### Deauth + Evil Twin Combo
- [x] Option `--deauth`: continuously deauth target clients from real AP
- [x] Clients reconnect → see rogue AP with same SSID → connect
- [x] Control deauth intensity (pps rate)
- [x] Stop deauth once target connects to rogue AP

### KARMA Attack (`netrecon/modules/karma_attacker.py`)
- [x] Sniff probe requests from nearby devices (in monitor mode)
- [x] Extract requested SSID from each probe frame
- [x] Respond with fake beacon announcing that SSID
- [x] Client auto-connects (pre-WPA3 devices)
- [x] Log all probe SSIDs seen: `output/sessions/<id>/probed_ssids.txt`
- [x] Filter: only respond to open-network probes (avoid WPA probes)

### WPA3 Downgrade Attack
- [x] Create Evil Twin with WPA2-only support (no WPA3/SAE)
- [x] Devices in WPA3 Transition Mode may fall back to WPA2
- [x] Capture WPA2 handshake from downgraded connection
- [x] Feed handshake to cracker module automatically

### SSID Confusion (CVE-2023-52424)
- [x] Create Evil Twin with matching BSSID but different security protocol
- [x] Exploit devices that trust BSSID but not SSID authentication
- [x] Research-only mode (print warning, require `--confirm-research` flag)

### CLI Commands
- [x] `netrecon wifi evil-twin --ssid "FreeWifi" --channel 6 -i wlan1` — open AP
- [x] `netrecon wifi evil-twin --clone AA:BB:CC:DD:EE:FF -i wlan1` — clone real AP
- [x] `netrecon wifi evil-twin --clone AA:BB:CC:DD:EE:FF --deauth -i wlan1` — deauth+clone
- [x] `netrecon wifi evil-twin --captive-portal --template hotel -i wlan1` — with portal
- [x] `netrecon wifi karma -i wlan0mon` — KARMA attack mode
- [x] `netrecon wifi wpa2-downgrade --ssid HomeWifi -i wlan1` — WPA3 downgrade
- [x] `netrecon wifi ssid-confusion --real-bssid AA:BB:CC:DD:EE:FF --confirm-research` — CVE-2023-52424
- [x] `netrecon wifi evil-twin stop` — cleanup

---

## 🔧 Implementation Notes

### hostapd.conf Template

```python
HOSTAPD_TEMPLATE = """
interface={interface}
driver=nl80211
ssid={ssid}
hw_mode=g
channel={channel}
macaddr_acl=0
auth_algs=1
ignore_broadcast_ssid=0
wmm_enabled=0
{wpa_block}
"""

WPA2_BLOCK = """
wpa=2
wpa_passphrase={password}
wpa_key_mgmt=WPA-PSK
wpa_pairwise=TKIP
rsn_pairwise=CCMP
"""
```

### dnsmasq.conf Template

```
interface={iface}
dhcp-range=192.168.100.10,192.168.100.200,255.255.255.0,12h
dhcp-option=3,192.168.100.1
dhcp-option=6,192.168.100.1
server=8.8.8.8
log-queries
address=/#/192.168.100.1
```

### KARMA Probe Sniffer

```python
from scapy.all import sniff, Dot11, Dot11ProbeReq

def karma_sniff(packet):
    if packet.haslayer(Dot11ProbeReq):
        ssid = packet[Dot11ProbeReq].info.decode("utf-8", errors="ignore")
        if ssid:  # not wildcard probe
            print(f"[KARMA] Probe for: {ssid} — responding")
            # Send fake beacon for this SSID
            send_fake_beacon(ssid, packet.addr2)

sniff(iface="wlan0mon", prn=karma_sniff, store=False)
```

---

## 🧪 Tests (`tests/test_evil_twin.py`)
- [x] Test hostapd config generation with correct fields
- [x] Test dnsmasq config generation
- [x] Test KARMA packet detection from synthetic probe frames
- [x] Test credential parsing from form POST data
- [x] Mock subprocess for hostapd/dnsmasq (no actual AP needed)

---

## 📊 Expected Output

```
╔══════════════════════════════════════════════════════════╗
║  👿 Evil Twin AP Active — NetRecon v2.0                  ║
╠══════════════════════════════════════════════════════════╣
║  SSID        : "HomeWifi_5G" (cloned from AA:BB:CC:DD)  ║
║  Channel     : 6                                         ║
║  Interface   : wlan1                                     ║
║  DHCP Server : 192.168.100.0/24 (dnsmasq)               ║
║  Captive Portal: ✅ Active on :80 (Hotel template)       ║
╠══════════════════════════════════════════════════════════╣
║  Connected Clients:                                      ║
║    • Samsung Galaxy S24  192.168.100.11  (21:03:45)     ║
║    • iPhone 14           192.168.100.12  (21:04:02)     ║
╠══════════════════════════════════════════════════════════╣
║  🔑 Portal Credentials:                                  ║
║    user@gmail.com / mypassword123  (21:04:10)           ║
╚══════════════════════════════════════════════════════════╝
```
