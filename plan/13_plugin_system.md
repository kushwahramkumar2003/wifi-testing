# 🔌 Module 13 — Plugin & Module System

> **Priority**: 🟢 LOW  
> **Depends on**: `01_architecture.md`  
> **Files**: `netrecon/registry.py`

---

## 📋 Checklist

### Plugin Registry (`netrecon/registry.py`)
- [ ] `ModuleRegistry` class — discovers and registers all modules
- [ ] Each module defines a `MANIFEST` dict:
  ```python
  MANIFEST = {
      "name": "arp_spoofer",
      "category": "mitm",
      "description": "ARP cache poisoning for MITM",
      "requires_root": True,
      "system_deps": ["arp"],
      "python_deps": ["scapy"],
      "version": "1.0.0",
  }
  ```
- [ ] Auto-scan `netrecon/modules/` on startup
- [ ] `netrecon plugins list` — list all available modules + status
- [ ] `netrecon plugins info <name>` — show manifest details
- [ ] `netrecon plugins check` — verify all dependencies for all plugins

### Community Plugins (future)
- [ ] Support loading plugins from `~/.netrecon/plugins/` directory
- [ ] Plugin install: `netrecon plugins install <url-or-name>`
- [ ] Plugin verification: hash check before loading
- [ ] Sandboxed execution (subprocess isolation for untrusted plugins)

### Attack Profiles (Preset Workflows)
- [ ] JSON profiles in `netrecon/profiles/`:
  - [ ] `wifi_audit.json` — full WiFi security assessment
  - [ ] `network_discovery.json` — host + service discovery
  - [ ] `mitm_basic.json` — ARP + DNS spoof + sniff
  - [ ] `red_team_wifi.json` — evil twin + karma + credential harvest
- [ ] `netrecon profile run wifi_audit -i wlan0mon`
- [ ] `netrecon profile list`
- [ ] `netrecon profile create <name>` — interactive profile builder

### CLI Commands
- [ ] `netrecon plugins list`
- [ ] `netrecon plugins check`
- [ ] `netrecon plugins info arp_spoofer`
- [ ] `netrecon profile run <name> --interface wlan0mon`
- [ ] `netrecon profile list`
