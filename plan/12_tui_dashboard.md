# 🖥️ Module 12 — Hacker TUI Dashboard (Textual)

> **Priority**: 🟢 LOW  
> **Depends on**: All modules  
> **Files**: `netrecon/tui/app.py`, `netrecon/tui/widgets/widgets.py`, `netrecon/tui/dashboard.tcss`  
> **Commands**: `netrecon tui launch`, `netrecon dashboard launch`

---

## 📋 Checklist

### Main Dashboard (`netrecon/tui/app.py`)
- [x] Full-screen Textual `App` with CSS-styled layout (`dashboard.tcss`)
- [x] **Pane 1 (top-left)**: Live packet stream — protocol-coloured scrollable log
- [x] **Pane 2 (top-right)**: Active hosts table with status indicators (🟢/🔴)
- [x] **Pane 3 (mid-right)**: Attack module status with rate + elapsed columns
- [x] **Pane 4 (bottom-left)**: Credential/finding feed — severity-coloured alerts
- [x] **Pane 5 (bottom)**: Command input bar + output static
- [x] **Header bar**: Interface, session ID, clock
- [x] **Footer bar**: Keybindings (q, Tab, F1–F4)
- [x] Compact 2-pane mode: `netrecon tui launch --compact`
- [x] Session replay: `netrecon dashboard replay --session <id>`
- [x] Rich static fallback when Textual not installed

### TUI Widgets (`netrecon/tui/widgets/widgets.py`)
- [x] `PacketStreamWidget` — scrolling live packet log, colour by protocol
- [x] `HostTableWidget` — live table with upsert_host(), status dots
- [x] `AttackStatusWidget` — per-module rows with rate + elapsed
- [x] `FindingsFeedWidget` — severity-coloured alert feed
- [x] `WifiScanWidget` — live WiFi network table with ASCII signal bars
- [x] `NetworkMapWidget` — ASCII network topology (gateway + hosts)

### Color Theme (Hacker)
- [x] Background: `#0D1117` (GitHub dark)
- [x] Borders: `#00FF41` (Matrix green)
- [x] Text: `#C9D1D9` (soft white)
- [x] Alerts/creds: `#EF4444` (red)
- [x] Success: `#00FF00` (bright green)
- [x] Protocol colors: DNS=cyan, HTTP=yellow, TCP=blue, WiFi=purple

### Module Integration
- [x] `push_event(type, data)` shared function — thread-safe queue writer
- [x] TUI reads queue via `asyncio.wait_for()` in `_consume_events()` worker
- [x] Compact mode: `netrecon tui launch --compact`
- [x] Session label: `netrecon tui launch --session <id>`

### CLI Commands
- [x] `netrecon tui launch` — full dashboard
- [x] `netrecon tui launch --compact` — minimal 2-pane view
- [x] `netrecon tui launch --session <id>` — label with session ID
- [x] `netrecon dashboard replay <id>` — replay session timeline
- [x] `netrecon dashboard show` — static snapshot

---

## 🔧 Usage

```python
# Any attack module can push events to the TUI:
from netrecon.tui.app import push_event

push_event("packet",  {"line": "GET / HTTP/1.1", "proto": "HTTP"})
push_event("host",    {"ip": "192.168.1.5", "mac": "aa:bb:cc:dd:ee:ff"})
push_event("finding", {"message": "Credential captured!", "severity": "critical"})
push_event("wifi",    {"ssid": "HomeNet", "bssid": "aa:bb:cc:11:22:33",
                       "channel": 6, "signal": -62, "enc": "WPA2"})
```
