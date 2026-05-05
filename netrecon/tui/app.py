"""
NetRecon TUI Dashboard App (Module 12)
Full-screen Textual app — 5-pane mission-control layout.
Falls back to a Rich static snapshot when Textual is not installed.
"""
from __future__ import annotations

import asyncio
import os
import platform
import time
from pathlib import Path
from typing import Optional

_CSS_PATH = Path(__file__).parent / "dashboard.tcss"

try:
    from textual.app import App, ComposeResult
    from textual.binding import Binding
    from textual.containers import Horizontal, Vertical, Container
    from textual.widgets import Header, Footer, Log, DataTable, Input, Static

    from netrecon.tui.widgets.widgets import (
        PacketStreamWidget, HostTableWidget, AttackStatusWidget,
        FindingsFeedWidget, WifiScanWidget, NetworkMapWidget,
    )

    _HAS_TEXTUAL = True
except ImportError:
    _HAS_TEXTUAL = False


# ─────────────────────────────────────────────────────────────────────────────
# Shared event queue (modules write here → TUI reads)
# ─────────────────────────────────────────────────────────────────────────────

event_queue: asyncio.Queue = asyncio.Queue()

def push_event(event_type: str, data: dict) -> None:
    """Thread-safe event push from any attack module.

    Usage::

        from netrecon.tui.app import push_event
        push_event("packet",  {"line": "GET / HTTP/1.1", "proto": "HTTP"})
        push_event("host",    {"ip": "192.168.1.5", "mac": "aa:bb:cc:dd:ee:ff"})
        push_event("finding", {"message": "Credential captured!", "severity": "critical"})
        push_event("wifi",    {"ssid": "HomeNet", "bssid": "aa:bb...", "channel": 6, "signal": -62, "enc": "WPA2"})
    """
    try:
        event_queue.put_nowait({"type": event_type, "data": data, "time": time.strftime("%H:%M:%S")})
    except asyncio.QueueFull:
        pass


if _HAS_TEXTUAL:

    class NetReconDashboard(App):
        """NetRecon Mission-Control TUI Dashboard."""

        CSS_PATH = str(_CSS_PATH)
        TITLE    = "⚡ NetRecon v2.0"
        BINDINGS = [
            Binding("q",      "quit",         "Quit",        show=True),
            Binding("ctrl+c", "quit",         "Quit"),
            Binding("tab",    "focus_next",   "Next Pane",   show=True),
            Binding("f1",     "focus_pane_1", "Packets"),
            Binding("f2",     "focus_pane_2", "Hosts"),
            Binding("f3",     "focus_pane_3", "Status"),
            Binding("f4",     "focus_pane_4", "Alerts"),
        ]

        def __init__(self, session_id: str = "", compact: bool = False, **kwargs):
            super().__init__(**kwargs)
            self.session_id = session_id or f"live-{int(time.time())}"
            self.compact    = compact
            self._start     = time.time()

        # ── Layout ────────────────────────────────────────────────────────────

        def compose(self) -> ComposeResult:
            yield Header(show_clock=True)

            if self.compact:
                # 2-pane compact view
                with Horizontal():
                    yield PacketStreamWidget(id="packet_stream", highlight=True,
                                             classes="pane").with_border_title("📡 Packets")
                    yield FindingsFeedWidget(id="findings_feed", highlight=True,
                                            classes="pane").with_border_title("🚨 Alerts")
            else:
                # Full 5-pane layout
                with Container(id="main_grid"):
                    # Row 1
                    with Vertical(id="col_left"):
                        yield PacketStreamWidget(
                            id="packet_stream", highlight=True, classes="pane"
                        ).with_border_title("📡 Live Packets")
                    with Vertical(id="col_right"):
                        yield HostTableWidget(id="host_table", classes="pane").with_border_title(
                            "🖥 Discovered Hosts"
                        )
                    # Row 2
                        yield AttackStatusWidget(id="attack_status", classes="pane").with_border_title(
                            "⚡ Attack Status"
                        )
                    with Vertical():
                        yield FindingsFeedWidget(
                            id="findings_feed", highlight=True, classes="pane"
                        ).with_border_title("🚨 Findings & Alerts")

                    # Row 3 — command bar (spans both columns)
                    with Horizontal(id="cmd_bar"):
                        yield Input(placeholder=" > command", id="cmd_input")
                        yield Static("", id="cmd_output")

            yield Footer()

        # ── Lifecycle ─────────────────────────────────────────────────────────

        async def on_mount(self) -> None:
            self.sub_title = f"Session: {self.session_id}"
            self.run_worker(self._consume_events(), exclusive=False, name="event-consumer")

        async def _consume_events(self) -> None:
            """Drain the shared event_queue and update widgets."""
            while True:
                try:
                    event = await asyncio.wait_for(event_queue.get(), timeout=0.2)
                except asyncio.TimeoutError:
                    continue

                etype = event.get("type")
                data  = event.get("data", {})

                if etype == "packet":
                    w = self.query_one("#packet_stream", PacketStreamWidget)
                    w.append_packet(data.get("line", ""), data.get("proto", "TCP"))

                elif etype == "host":
                    w = self.query_one("#host_table", HostTableWidget)
                    w.upsert_host(
                        data.get("ip","?"), data.get("mac","?"),
                        data.get("vendor","?"), data.get("status","up"),
                        data.get("ports",""),
                    )

                elif etype == "attack":
                    w = self.query_one("#attack_status", AttackStatusWidget)
                    w.upsert_module(
                        data.get("module","?"), data.get("target","—"),
                        data.get("rate","—"), data.get("elapsed","—"),
                        data.get("status","running"),
                    )

                elif etype == "finding":
                    w = self.query_one("#findings_feed", FindingsFeedWidget)
                    w.push_finding(data.get("message",""), data.get("severity","info"))

                elif etype == "wifi":
                    try:
                        w = self.query_one("#wifi_scan", WifiScanWidget)
                        w.upsert_network(
                            data.get("ssid",""), data.get("bssid",""),
                            data.get("channel", 0), data.get("signal",-80),
                            data.get("enc","?"), data.get("clients",0),
                        )
                    except Exception:
                        pass

        # ── Command input ──────────────────────────────────────────────────────

        async def on_input_submitted(self, event: Input.Submitted) -> None:
            cmd = event.value.strip()
            event.input.clear()
            if not cmd:
                return
            out = self.query_one("#cmd_output", Static)
            out.update(f"[dim]> {cmd}[/dim]")
            # Push as finding so it's logged
            push_event("finding", {"message": f"CMD: {cmd}", "severity": "info"})

        # ── Actions ───────────────────────────────────────────────────────────

        def action_focus_pane_1(self) -> None:
            self.query_one("#packet_stream").focus()

        def action_focus_pane_2(self) -> None:
            self.query_one("#host_table").focus()

        def action_focus_pane_3(self) -> None:
            self.query_one("#attack_status").focus()

        def action_focus_pane_4(self) -> None:
            self.query_one("#findings_feed").focus()


def run_dashboard(session_id: str = "", compact: bool = False) -> None:
    """Launch the Textual TUI dashboard (requires: pip install textual)."""
    if not _HAS_TEXTUAL:
        _fallback_snapshot()
        return
    app = NetReconDashboard(session_id=session_id, compact=compact)
    app.run()


def _fallback_snapshot() -> None:
    """Rich-based static fallback when textual is not installed."""
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.columns import Columns

    c = Console()
    c.print(Panel(
        "[bold bright_cyan]NetRecon v2.0[/bold bright_cyan]\n"
        "[yellow]Textual is not installed.[/yellow]\n"
        "Install it: [bold]pip install textual[/bold]\n\n"
        "[dim]Falling back to static Rich dashboard...[/dim]",
        title="⚡ NetRecon TUI",
        border_style="green",
    ))

    from netrecon.utils.reporter import list_sessions
    sessions = list_sessions()[:5]
    t = Table(title="Recent Sessions", border_style="bright_cyan")
    t.add_column("ID", style="key")
    t.add_column("Type")
    t.add_column("Status")
    for s in sessions:
        t.add_row(s.get("session_id","?"), s.get("attack_type","?"), s.get("status","?"))
    c.print(t)
    c.print("\n[dim]Install textual for the live dashboard: pip install textual[/dim]")
