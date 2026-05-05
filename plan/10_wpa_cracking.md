# 🔓 Module 10 — Advanced WPA/WPA2/WPA3 Cracking

> **Priority**: 🟡 MEDIUM  
> **Depends on**: `01_architecture.md`, `07_wifi_attacks.md`  
> **Files**: `netrecon/core/cracker.py` (extended)  
> **Commands**: `netrecon crack`

---

## 🎯 Overview

Extends existing cracking module with advanced techniques:
- **PMKID cracking** (clientless, no handshake needed)
- **Hashcat rule-based attack** (smarter than dictionary)
- **John the Ripper** fallback
- **Rainbow table support**
- **Distributed cracking** (multi-GPU, remote agents)
- **Online wordlist download manager**
- **WPA Enterprise / EAP credential capture**
- **Live hashcat progress display**

---

## ⚠️ Educational Disclaimer
> Password cracking is only authorized against networks/systems you own or have explicit permission to test.

---

## 📋 Checklist

### Hashcat Wrapper — Extended (`netrecon/core/cracker.py`)
- [ ] Attack modes supported:
  - [ ] `-a 0` — Dictionary attack (straight)
  - [ ] `-a 1` — Combination attack (two wordlists combined)
  - [ ] `-a 3` — Brute-force / mask attack
  - [ ] `-a 6` — Hybrid: wordlist + mask
  - [ ] `-a 7` — Hybrid: mask + wordlist
- [ ] Hash types supported:
  - [ ] `-m 2500` — WPA/WPA2 (legacy .hccapx)
  - [ ] `-m 22000` — WPA/WPA2 PMKID+EAPOL (modern)
  - [ ] `-m 16800` — WPA-PMKID only
  - [ ] `-m 5500` — NetNTLMv1
  - [ ] `-m 5600` — NetNTLMv2
  - [ ] `-m 0` — MD5
  - [ ] `-m 1000` — NTLM
  - [ ] `-m 1800` — SHA-512crypt
- [ ] Live progress parsing from hashcat stderr:
  - [ ] `Speed.#1`: current H/s rate
  - [ ] `Progress`: candidates tried / total
  - [ ] `Recovered`: passwords found
  - [ ] `Time.Estimated`: ETA
- [ ] Display in Rich `Live` progress panel

### Hashcat Rules Engine
- [ ] Bundle common rules files in `wordlists/rules/`:
  - [ ] `best64.rule` — Hashcat's best 64 rules
  - [ ] `dive.rule` — comprehensive mutations
  - [ ] `leetspeak.rule` — 1337 substitutions
  - [ ] `togglecase.rule` — mixed case
  - [ ] `netrecon_wifi.rule` — WiFi-specific (add numbers, common suffixes like "2024", "wifi", "home")
- [ ] `netrecon crack wpa -c cap.hccapx -w rockyou.txt --rules best64.rule`
- [ ] Chain multiple rules: `--rules best64.rule --rules dive.rule`

### Mask Attack (Brute-Force with Patterns)
- [ ] WiFi-specific mask presets:
  ```
  8-digit numeric:     ?d?d?d?d?d?d?d?d
  8-char alpha+num:    ?a?a?a?a?a?a?a?a
  Telecom-style:       07?d?d?d?d?d?d?d?d?d   (UK mobile)
  Date-based:          ?d?d?d?d20?d?d          (DDMMYYYY)
  Common suffixes:     password?d?d?d?d
  ```
- [ ] `netrecon crack mask -c cap.hccapx --mask "?d?d?d?d?d?d?d?d"` — 8-digit
- [ ] Generate custom mask interactively with TUI prompt

### John the Ripper Fallback
- [ ] `john --format=wpapsk --wordlist=rockyou.txt cap.hccapx`
- [ ] Parse john output: `{password}       ({SSID})`
- [ ] Use when hashcat unavailable (no GPU)

### Wordlist Manager (`netrecon/commands/crack.py`)
- [ ] `netrecon crack wordlist list` — show installed wordlists
- [ ] `netrecon crack wordlist download rockyou` — download from SecLists
- [ ] `netrecon crack wordlist download --url <URL>` — custom download
- [ ] Pre-configured sources:
  - [ ] rockyou.txt (~133M passwords)
  - [ ] SecLists WiFi passwords
  - [ ] CrackStation lookup
  - [ ] HIBP (Have I Been Pwned) wordlist link
- [ ] `netrecon crack wordlist generate --ssid "HomeWifi" --output custom.txt`
  - [ ] Generate WiFi-specific candidates: SSID+numbers, SSID+year, common routers default patterns

### SSID-Based Wordlist Generator
- [ ] Logic: if SSID = "HomeWifi2024", generate:
  - `HomeWifi2024`, `homewifi2024`, `HOMEWIFI2024`
  - `HomeWifi`, `HomeWifi123`, `HomeWifi2023`, `HomeWifi2025`
  - `homewifi`, `wifi2024`, `2024wifi`
  - ISP default patterns: `ARRIS-XXXX`, `Linksys XXXX`, `TP-Link_XXXX`
- [ ] Save to `wordlists/generated/<ssid>_wordlist.txt`

### WPA Enterprise (EAP) Capture
- [ ] Use `hostapd-wpe` to set up rogue WPA Enterprise AP
- [ ] Capture EAP identity + challenge responses (MSCHAPV2)
- [ ] Extract MSCHAPv2 challenge/response from `hostapd-wpe.log`
- [ ] Convert to hashcat format: `netrecon crack eap -f hostapd-wpe.log`
- [ ] Crack with `hashcat -m 5500` (NetNTLMv1) or `-m 5600` (NetNTLMv2)
- [ ] Display cracked AD credentials: domain\username:password

### GPU Detection & Optimization
- [ ] Detect available GPUs via `hashcat -I`
- [ ] Auto-select: CUDA (NVIDIA) → OpenCL (AMD) → CPU fallback
- [ ] Warn if CPU-only (estimate crack time for rockyou vs 8-digit mask)
- [ ] `--optimized-kernel` flag for supported hash types

### Crack History & Session Resume
- [ ] `hashcat --session netrecon_<timestamp>` — named sessions
- [ ] `netrecon crack resume <session>` — resume interrupted session
- [ ] Save crack sessions to `output/sessions/<id>/crack_sessions/`
- [ ] Show last N crack results: `netrecon crack history`

### CLI Commands
- [ ] `netrecon crack wpa -c cap.hccapx -w rockyou.txt` — basic WPA crack
- [ ] `netrecon crack wpa -c cap.hccapx -w rockyou.txt --rules best64.rule`
- [ ] `netrecon crack pmkid -c hash.txt -w rockyou.txt` — PMKID crack
- [ ] `netrecon crack mask -c cap.hccapx --mask "?d?d?d?d?d?d?d?d"` — brute mask
- [ ] `netrecon crack hash -c hashes.txt --type ntlmv2 -w rockyou.txt`
- [ ] `netrecon crack eap -f hostapd-wpe.log -w rockyou.txt`
- [ ] `netrecon crack wordlist download rockyou`
- [ ] `netrecon crack wordlist generate --ssid "HomeWifi" --channel 6`
- [ ] `netrecon crack resume <session-name>`
- [ ] `netrecon crack history` — last 10 cracked passwords

---

## 🔧 Live Hashcat Progress Parsing

```python
import subprocess, re
from rich.live import Live
from rich.panel import Panel
from rich.table import Table

def run_hashcat_live(cmd: list):
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, bufsize=1)
    stats = {"speed": "0 H/s", "progress": "0%", "eta": "N/A", "found": 0}

    pattern = {
        "speed":    r"Speed\.#1\s*:\s*([\d.,]+\s*\w+/s)",
        "progress": r"Progress\s*:\s*([\d.]+%)",
        "eta":      r"Time\.Estimated\s*:\s*(.+)",
        "found":    r"Recovered\s*:\s*(\d+)/",
    }

    with Live(auto_refresh=True, refresh_per_second=2) as live:
        for line in proc.stdout:
            for key, pat in pattern.items():
                m = re.search(pat, line)
                if m:
                    stats[key] = m.group(1)
            
            t = Table(title="🔓 Hashcat Progress")
            t.add_column("Metric", style="cyan")
            t.add_column("Value",  style="bold yellow")
            t.add_row("Speed",    stats["speed"])
            t.add_row("Progress", stats["progress"])
            t.add_row("ETA",      stats["eta"])
            t.add_row("Found",    str(stats["found"]))
            live.update(Panel(t))

    proc.wait()
    return stats["found"] > 0
```

---

## 🧪 Tests
- [ ] Test hashcat command construction for each attack mode
- [ ] Test progress line parsing regex (speed, progress, eta, found)
- [ ] Test SSID-based wordlist generation logic
- [ ] Test MSCHAPv2 hash extraction from hostapd-wpe.log
- [ ] Test wordlist download with mock HTTP server
