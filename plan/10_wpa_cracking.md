# 🔓 Module 10 — Advanced WPA/WPA2/WPA3 Cracking

> **Priority**: 🟡 MEDIUM  
> **Depends on**: `01_architecture.md`, `07_wifi_attacks.md`  
> **Files**: `netrecon/core/cracker.py`, `netrecon/core/cracker_extras.py`  
> **Commands**: `netrecon crack`

---

## 🎯 Overview

Extends existing cracking module with advanced techniques:
- **PMKID cracking** (clientless, no handshake needed)
- **Hashcat rule-based attack** (smarter than dictionary)
- **John the Ripper** fallback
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
- [x] Attack modes supported:
  - [x] `-a 0` — Dictionary attack (straight)
  - [x] `-a 1` — Combination attack (two wordlists combined)
  - [x] `-a 3` — Brute-force / mask attack
  - [x] `-a 6` — Hybrid: wordlist + mask
  - [x] `-a 7` — Hybrid: mask + wordlist
- [x] Hash types supported:
  - [x] `-m 2500` — WPA/WPA2 (legacy .hccapx)
  - [x] `-m 22000` — WPA/WPA2 PMKID+EAPOL (modern)
  - [x] `-m 16800` — WPA-PMKID only
  - [x] `-m 5500` — NetNTLMv1
  - [x] `-m 5600` — NetNTLMv2
  - [x] `-m 0` — MD5
  - [x] `-m 1000` — NTLM
  - [x] `-m 1800` — SHA-512crypt
- [x] Live progress parsing from hashcat stderr:
  - [x] `Speed.#1`: current H/s rate
  - [x] `Progress`: candidates tried / total
  - [x] `Recovered`: passwords found
  - [x] `Time.Estimated`: ETA
- [x] Display in Rich `Live` progress panel

### Hashcat Rules Engine
- [x] Bundle common rules files in `wordlists/rules/`:
  - [x] `best64.rule` — Hashcat's best 64 rules
  - [x] `dive.rule` — comprehensive mutations
  - [x] `leetspeak.rule` — 1337 substitutions
  - [x] `togglecase.rule` — mixed case
  - [x] `netrecon_wifi.rule` — WiFi-specific suffixes (2024, wifi, home…)
- [x] `netrecon crack wpa -c cap.hccapx -w rockyou.txt --rules best64.rule`
- [x] Chain multiple rules: `--rules best64.rule --rules dive.rule`

### Mask Attack (Brute-Force with Patterns)
- [x] WiFi-specific mask presets:
  ```
  8-digit numeric:     ?d?d?d?d?d?d?d?d
  8-char alpha+num:    ?a?a?a?a?a?a?a?a
  Telecom-style:       07?d?d?d?d?d?d?d?d?d   (UK mobile)
  Date-based:          ?d?d?d?d20?d?d          (DDMMYYYY)
  Common suffixes:     password?d?d?d?d
  ```
- [x] `netrecon crack mask -c cap.hccapx --mask "?d?d?d?d?d?d?d?d"` — 8-digit
- [x] `--preset 8-digit|telecom-uk|date-ddmmyyyy|password-year` presets

### John the Ripper Fallback
- [x] `john --format=wpapsk --wordlist=rockyou.txt cap.hccapx`
- [x] Parse john output: `{password}       ({SSID})`
- [x] Use when hashcat unavailable (no GPU)

### Wordlist Manager (`netrecon/commands/crack.py`)
- [x] `netrecon crack wordlist list` — show installed wordlists
- [x] `netrecon crack wordlist download rockyou` — download from GitHub/system
- [x] `netrecon crack wordlist download --url <URL>` — custom download
- [x] Pre-configured sources:
  - [x] rockyou.txt (~133M passwords)
  - [x] SecLists WiFi passwords
  - [x] xato-net 10M passwords
  - [x] Top-1M common passwords
- [x] `netrecon crack wordlist generate --ssid "HomeWifi" --output custom.txt`
  - [x] Generate WiFi-specific candidates: SSID+numbers, SSID+year, ISP defaults

### SSID-Based Wordlist Generator
- [x] Logic: if SSID = "HomeWifi2024", generate:
  - `HomeWifi2024`, `homewifi2024`, `HOMEWIFI2024`
  - `HomeWifi`, `HomeWifi123`, `HomeWifi2023`, `HomeWifi2025`
  - `homewifi`, `wifi2024`, `2024wifi`
  - ISP default patterns: `ARRIS-XXXX`, `Linksys-XXXX`, `TP-Link_XXXX`
- [x] Save to `wordlists/generated/<ssid>_wordlist.txt`

### WPA Enterprise (EAP) Capture
- [x] Use `hostapd-wpe` to set up rogue WPA Enterprise AP
- [x] Capture EAP identity + challenge responses (MSCHAPV2)
- [x] Extract MSCHAPv2 challenge/response from `hostapd-wpe.log`
- [x] Convert to hashcat format: `netrecon crack eap -f hostapd-wpe.log`
- [x] Crack with `hashcat -m 5500` (NetNTLMv1) or `-m 5600` (NetNTLMv2)
- [x] Display cracked AD credentials: `domain\username:password`

### GPU Detection & Optimization
- [x] Detect available GPUs via `hashcat -I`
- [x] Auto-select: CUDA (NVIDIA) → OpenCL (AMD) → CPU fallback
- [x] Warn if CPU-only (estimate crack time for rockyou vs 8-digit mask)
- [x] `--optimized` / `-O` flag for supported hash types

### Crack History & Session Resume
- [x] `hashcat --session netrecon_<timestamp>` — named sessions
- [x] `netrecon crack resume <session>` — resume interrupted session
- [x] Save crack sessions to `output/sessions/crack_sessions/`
- [x] Show last N crack results: `netrecon crack history`

### CLI Commands
- [x] `netrecon crack wpa -c cap.hccapx -w rockyou.txt` — basic WPA crack
- [x] `netrecon crack wpa -c cap.hccapx -w rockyou.txt --rules best64.rule`
- [x] `netrecon crack pmkid -c hash.txt -w rockyou.txt` — PMKID crack
- [x] `netrecon crack mask -c cap.hccapx --mask "?d?d?d?d?d?d?d?d"` — brute mask
- [x] `netrecon crack hash hashes.txt -m 5600 -w rockyou.txt`
- [x] `netrecon crack eap -f hostapd-wpe.log -w rockyou.txt`
- [x] `netrecon crack wordlist download rockyou`
- [x] `netrecon crack wordlist generate --ssid "HomeWifi" --channel 6`
- [x] `netrecon crack resume <session-name>`
- [x] `netrecon crack history` — last 10 cracked passwords
- [x] `netrecon crack gpu` — show GPU/backend info
- [x] `netrecon crack types` — hash type reference

---

## 🧪 Tests
- [x] Test hashcat command construction for each attack mode
- [x] Test progress line parsing regex (speed, progress, eta, found)
- [x] Test SSID-based wordlist generation logic
- [x] Test MSCHAPv2 hash extraction from hostapd-wpe.log
- [x] Test wordlist download with mock HTTP server
