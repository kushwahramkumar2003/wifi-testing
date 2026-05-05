# 🎭 Module 02 — MAC Spoofing & Identity Manipulation

> **Priority**: 🔴 HIGH  
> **Depends on**: `01_architecture.md`  
> **File**: `netrecon/modules/mac_spoofer.py`  
> **Command**: `netrecon spoof mac`

---

## 🎯 Overview

MAC address manipulation is the foundation for most Layer 2 attacks. This module extends the basic `utils mac` command into a full identity-manipulation engine supporting:
- Permanent / temporary / random MAC spoofing
- Vendor-targeted spoofing (impersonate specific device brands)
- MAC address cloning (clone a discovered victim's MAC)
- Interface identity restoration

---

## ⚠️ Educational Disclaimer

> This module is for authorized penetration testing and educational research only.  
> MAC spoofing without authorization may violate network policies and applicable laws.

---

## 📋 Checklist

### Core MAC Spoofer (`netrecon/modules/mac_spoofer.py`)
- [x] Class `MACSpoofer` with methods:
  - [x] `get_current_mac(interface: str) -> str`
  - [x] `set_mac(interface: str, mac: str) -> bool`
  - [x] `restore_original_mac(interface: str) -> bool`
  - [x] `generate_random_mac(vendor_prefix: str = None) -> str`
  - [x] `clone_mac(source_mac: str, interface: str) -> bool`
- [x] Store original MAC in `output/sessions/<session_id>/original_mac.txt` before changing
- [x] Validate MAC format (regex: `^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$`)
- [x] Ensure bit 1 of first byte is 0 (unicast) and bit 0 is 0 (globally unique or locally administered)

### Vendor Database (`netrecon/data/oui_vendors.json`)
- [x] Download and parse IEEE OUI database (partial, top 500 vendors)
- [x] Include popular vendors: Apple, Samsung, Intel, Cisco, TP-Link, Netgear, Realtek, Qualcomm
- [x] Function `get_vendor_prefix(vendor_name: str) -> str`
- [x] Function `lookup_vendor(mac: str) -> str` (reverse lookup)
- [ ] Cache vendor DB locally; refresh on `netrecon utils update-oui`

### CLI Commands (`netrecon/commands/spoof.py`)
- [x] `netrecon spoof mac --interface wlan0 --random` — random MAC
- [x] `netrecon spoof mac --interface wlan0 --vendor "Apple"` — vendor-specific random
- [x] `netrecon spoof mac --interface wlan0 --address AA:BB:CC:DD:EE:FF` — specific MAC
- [x] `netrecon spoof mac --interface wlan0 --clone <target-ip>` — clone discovered host's MAC
- [x] `netrecon spoof mac --interface wlan0 --restore` — restore original
- [x] `netrecon spoof mac --interface wlan0 --info` — show current vs original MAC

### Auto-Restore on Exit
- [x] Register `atexit` handler to restore MAC on clean exit
- [x] Handle SIGINT/SIGTERM for graceful cleanup
- [x] Warn user if MAC was not restored after crash (check on next startup)

### Integration with Other Modules
- [x] Before starting ARP spoof → auto-randomize MAC (optional flag `--spoof-mac`)
- [x] Before Evil Twin → set MAC to match target AP vendor
- [x] After any attack → restore MAC (with `--auto-restore` flag)

### Advanced Features
- [x] **MAC Cycling**: Rotate MAC every N seconds (for evasion)
  - [x] `netrecon spoof mac --cycle --interval 30 --interface wlan0`
- [ ] **Probe Request Spoofing**: Change MAC mid-capture to confuse IDS
- [ ] **Multi-Interface**: Spoof MACs on multiple interfaces simultaneously
- [x] **Persistence mode**: Apply MAC change permanently via udev rules

---

## 🔧 Implementation Notes

### Method to Change MAC (Linux)

```python
import subprocess, re

def set_mac(interface: str, new_mac: str) -> bool:
    # Bring interface down
    subprocess.run(["ip", "link", "set", interface, "down"], check=True)
    # Change MAC
    subprocess.run(["ip", "link", "set", interface, "address", new_mac], check=True)
    # Bring interface up
    subprocess.run(["ip", "link", "set", interface, "up"], check=True)
    # Verify
    result = subprocess.run(["ip", "link", "show", interface], capture_output=True, text=True)
    return new_mac.lower() in result.stdout.lower()
```

### Vendor-Specific Random MAC

```python
import random

OUI_DATABASE = {
    "Apple":   ["A4:C3:F0", "00:17:F2", "AC:DE:48"],
    "Samsung": ["00:16:6C", "10:D5:42", "20:64:32"],
    "Cisco":   ["00:00:0C", "00:1B:D5"],
    # ... more
}

def generate_vendor_mac(vendor: str) -> str:
    prefix = random.choice(OUI_DATABASE.get(vendor, []))
    suffix = ":".join(f"{random.randint(0,255):02X}" for _ in range(3))
    return f"{prefix}:{suffix}"
```

---

## 🧪 Tests (`tests/test_mac_spoofer.py`)
- [x] Test MAC format validation (valid/invalid cases)
- [x] Test random MAC generation (correct format, unicast bit)
- [x] Test vendor lookup with known OUIs
- [x] Mock `subprocess.run` and verify correct commands are called
- [x] Test restore flow (original MAC saved and restored correctly)

---

## 📊 Expected Output

```
╔══════════════════════════════════════════════╗
║     MAC Spoofer — NetRecon v2.0              ║
╠══════════════════════════════════════════════╣
║ Interface   : wlan0                          ║
║ Original MAC: 74:DA:38:XX:XX:XX (Intel)      ║
║ New MAC     : A4:C3:F0:7E:2A:91 (Apple)      ║
║ Mode        : Vendor Spoof                   ║
║ Status      : ✅ Applied Successfully         ║
╚══════════════════════════════════════════════╝
```
