# 🔌 Module 13 — Plugin & Module System

> **Priority**: 🟢 LOW  
> **Depends on**: `01_architecture.md`  
> **Files**: `netrecon/registry.py`, `netrecon/commands/plugins.py`, `netrecon/profiles/`

---

## 📋 Checklist

### Plugin Registry (`netrecon/registry.py`)
- [x] `ModuleRegistry` class — discovers and registers all modules
- [x] `PluginManifest` dataclass — full manifest with:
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
- [x] Auto-scan `netrecon/modules/` on startup (both `MODULE_INFO` and `MANIFEST`)
- [x] `netrecon plugins list` — list all modules + version + deps OK status
- [x] `netrecon plugins info <name>` — show manifest details + dep status table
- [x] `netrecon plugins check` — verify all dependencies for all plugins

### Community Plugins
- [x] Load plugins from `~/.netrecon/plugins/` directory
- [x] Plugin install: `netrecon plugins install <url>` — downloads .py + writes .sha256 sidecar
- [x] Plugin verification: sha256 hash check before loading (reject tampered files)
- [x] Sandboxed: loaded via `importlib.util.spec_from_file_location` (process isolation for full sandbox is future work)

### Attack Profiles (Preset Workflows)
- [x] JSON profiles in `netrecon/profiles/`:
  - [x] `wifi_audit.json` — scan → monitor → capture → crack → report
  - [x] `network_discovery.json` — host + port scan + banner grab + report
  - [x] `mitm_basic.json` — ARP + DNS spoof + credential sniff + report
  - [x] `red_team_wifi.json` — evil twin + KARMA + credential harvest
- [x] `netrecon profile run wifi_audit -i wlan0mon` — executes each step
- [x] `netrecon profile list` — shows all profiles with step count
- [x] `netrecon profile create <name>` — interactive profile builder
- [x] `--dry-run` flag — prints steps without executing

### CLI Commands
- [x] `netrecon plugins list`
- [x] `netrecon plugins check`
- [x] `netrecon plugins info arp_spoofer`
- [x] `netrecon plugins install <url>`
- [x] `netrecon profile run <name> --interface wlan0mon`
- [x] `netrecon profile run <name> --dry-run`
- [x] `netrecon profile list`
- [x] `netrecon profile create <name>`
