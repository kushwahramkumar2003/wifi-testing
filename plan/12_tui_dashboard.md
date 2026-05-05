# 🖥️ Module 12 — Hacker TUI Dashboard (Textual)

> **Priority**: 🟢 LOW  
> **Depends on**: All modules  
> **Files**: `netrecon/tui/app.py`, `netrecon/tui/widgets/`  
> **Commands**: `netrecon tui`, `netrecon dashboard`

---

## 🎯 Overview

A full-screen, real-time Textual TUI dashboard with multiple panes showing live data from all running attack modules simultaneously. Think of it as a "mission control" for a pentest session.

---

## 📋 Checklist

### Main Dashboard (`netrecon/tui/app.py`)
- [ ] Full-screen Textual `App` with CSS-styled layout
- [ ] **Pane 1 (top-left)**: Live packet stream (scrollable log)
- [ ] **Pane 2 (top-right)**: Active hosts + status indicators
- [ ] **Pane 3 (middle-left)**: Current attack status (module, target, rate, elapsed)
- [ ] **Pane 4 (middle-right)**: Credential/finding feed (real-time alerts)
- [ ] **Pane 5 (bottom)**: Command input + output log
- [ ] **Header bar**: Interface, IP, MAC, session ID, uptime
- [ ] **Footer bar**: Keybindings, system RAM/CPU, active modules count

### TUI Widgets (`netrecon/tui/widgets/`)
- [ ] `PacketStreamWidget` — scrolling live packet log, color by protocol
- [ ] `HostTableWidget` — live table of discovered hosts with status dots
- [ ] `AttackStatusWidget` — per-module progress bars + stats
- [ ] `FindingsFeedWidget` — alert panel for credentials, new hosts, anomalies
- [ ] `CommandWidget` — embedded InquirerPy or Textual Input for commands
- [ ] `NetworkMapWidget` — ASCII network topology diagram (live)
- [ ] `WifiScanWidget` — live WiFi network table with signal bars

### Color Theme (Hacker)
- [ ] Background: `#0D1117` (GitHub dark)
- [ ] Borders: `#00FF41` (Matrix green)
- [ ] Text: `#C9D1D9` (soft white)
- [ ] Alerts/creds: `#FF0000` (red)
- [ ] Success: `#00FF00` (bright green)
- [ ] Protocol colors: DNS=cyan, HTTP=yellow, TCP=blue, WiFi=purple

### Module Integration
- [ ] Each attack module writes events to a shared `asyncio.Queue`
- [ ] TUI reads queue and updates widgets via `call_from_thread()`
- [ ] Suspend TUI → run InquirerPy menu → resume TUI
- [ ] Start/stop modules from TUI command bar

### CLI Commands
- [ ] `netrecon tui` — launch full dashboard
- [ ] `netrecon tui --layout compact` — minimal 2-pane view
- [ ] `netrecon tui --session <id>` — replay a session in TUI

---

## 🔧 Textual App Skeleton

```python
from textual.app import App, ComposeResult
from textual.widgets import Header, Footer, Log, DataTable
from textual.containers import Container, Horizontal, Vertical

class NetReconDashboard(App):
    CSS_PATH = "dashboard.tcss"

    def compose(self) -> ComposeResult:
        yield Header()
        with Horizontal():
            with Vertical(id="left"):
                yield Log(id="packet_stream", highlight=True)
                yield DataTable(id="host_table")
            with Vertical(id="right"):
                yield Log(id="findings_feed")
                yield DataTable(id="attack_status")
        yield Footer()

    async def on_mount(self):
        # Start background data producers
        self.run_worker(self._feed_packets(), exclusive=False)

    async def _feed_packets(self):
        while True:
            pkt = await self.packet_queue.get()
            self.query_one("#packet_stream", Log).write_line(str(pkt))
```

---

## 🧪 Tests
- [ ] Test widget data binding (mock queue events)
- [ ] Test TUI launches without error in headless mode
- [ ] Test color theme CSS parsing
