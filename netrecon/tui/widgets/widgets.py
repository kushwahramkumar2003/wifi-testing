"""
NetRecon TUI Dashboard Widgets (Module 12)
Small, focused widget classes used by app.py.
"""
from __future__ import annotations

import asyncio
import time
from typing import Optional

from rich.text import Text

try:
    from textual.app import ComposeResult
    from textual.widgets import DataTable, Log, Static, Input
    from textual.reactive import reactive
    _HAS_TEXTUAL = True
except ImportError:
    _HAS_TEXTUAL = False


# ─────────────────────────────────────────────────────────────────────────────
# Protocol colour helper
# ─────────────────────────────────────────────────────────────────────────────

_PROTO_COLOURS = {
    "DNS":  "bright_cyan",
    "HTTP": "yellow",
    "HTTPS":"bright_magenta",
    "TCP":  "bright_blue",
    "UDP":  "bright_green",
    "WiFi": "magenta",
    "ARP":  "bright_red",
}

def _proto_colour(proto: str) -> str:
    return _PROTO_COLOURS.get(proto.upper(), "white")


if _HAS_TEXTUAL:
    from textual.widget import Widget

    # ─────────────────────────────────────────────────────────────────────────
    # PacketStreamWidget
    # ─────────────────────────────────────────────────────────────────────────

    class PacketStreamWidget(Log):
        """Scrolling live packet log, coloured by protocol.

        Call ``append_packet(line, proto)`` from any thread via
        ``app.call_from_thread(widget.append_packet, line, proto)``.
        """
        DEFAULT_CSS = "PacketStreamWidget { border-title-color: #00FF41; }"

        def append_packet(self, line: str, proto: str = "TCP") -> None:
            colour = _proto_colour(proto)
            ts = time.strftime("%H:%M:%S")
            self.write_line(f"[{colour}][{ts}] [{proto:5s}][/{colour}] {line}")


    # ─────────────────────────────────────────────────────────────────────────
    # HostTableWidget
    # ─────────────────────────────────────────────────────────────────────────

    class HostTableWidget(DataTable):
        """Live table of discovered hosts with status indicators."""

        _hosts: dict[str, dict] = {}

        def on_mount(self) -> None:
            self.add_columns("IP", "MAC", "Vendor", "Status", "Ports")
            self.cursor_type = "row"

        def upsert_host(self, ip: str, mac: str = "?", vendor: str = "?",
                        status: str = "up", ports: str = "") -> None:
            """Add or update a host row. Safe to call from any thread."""
            if ip not in self._hosts:
                self._hosts[ip] = {}
                self.add_row(ip, mac, vendor, self._status_cell(status), ports, key=ip)
            else:
                row = self.get_row(ip)
                self.update_cell(ip, "MAC",    mac)
                self.update_cell(ip, "Vendor", vendor)
                self.update_cell(ip, "Status", self._status_cell(status))
                self.update_cell(ip, "Ports",  ports)

        @staticmethod
        def _status_cell(status: str) -> str:
            return "🟢 up" if status == "up" else "🔴 down"


    # ─────────────────────────────────────────────────────────────────────────
    # AttackStatusWidget
    # ─────────────────────────────────────────────────────────────────────────

    class AttackStatusWidget(DataTable):
        """Per-module progress bars + stats table."""

        def on_mount(self) -> None:
            self.add_columns("Module", "Target", "Rate", "Elapsed", "Status")
            self.cursor_type = "row"

        def upsert_module(self, module: str, target: str = "—",
                          rate: str = "—", elapsed: str = "—",
                          status: str = "running") -> None:
            icon = "⚡" if status == "running" else "✅" if status == "done" else "⏸"
            if module in [self.get_row_index(r) for r in self.rows]:
                self.update_cell(module, "Target",  target)
                self.update_cell(module, "Rate",    rate)
                self.update_cell(module, "Elapsed", elapsed)
                self.update_cell(module, "Status",  f"{icon} {status}")
            else:
                self.add_row(module, target, rate, elapsed,
                             f"{icon} {status}", key=module)


    # ─────────────────────────────────────────────────────────────────────────
    # FindingsFeedWidget
    # ─────────────────────────────────────────────────────────────────────────

    class FindingsFeedWidget(Log):
        """Real-time alert panel — credentials, new hosts, anomalies."""

        _SEVERITY_COLOURS = {
            "critical": "#EF4444",
            "warning":  "#F59E0B",
            "info":     "#22D3EE",
            "success":  "#00FF00",
        }

        def push_finding(self, message: str, severity: str = "info") -> None:
            colour = self._SEVERITY_COLOURS.get(severity, "#C9D1D9")
            ts     = time.strftime("%H:%M:%S")
            icon   = {"critical": "🔴", "warning": "🟡", "success": "🟢"}.get(severity, "🔵")
            self.write_line(f"[{colour}][{ts}] {icon} {message}[/{colour}]")


    # ─────────────────────────────────────────────────────────────────────────
    # WifiScanWidget
    # ─────────────────────────────────────────────────────────────────────────

    class WifiScanWidget(DataTable):
        """Live WiFi network table with signal strength indicator."""

        def on_mount(self) -> None:
            self.add_columns("SSID", "BSSID", "Ch", "Signal", "Enc", "Clients")
            self.cursor_type = "row"

        def upsert_network(self, ssid: str, bssid: str, channel: int,
                           signal_dbm: int, enc: str, clients: int = 0) -> None:
            bars = self._signal_bars(signal_dbm)
            key  = bssid.replace(":", "")
            row_data = (ssid or "<hidden>", bssid, str(channel),
                        f"{bars} {signal_dbm}dBm", enc, str(clients))
            try:
                for col, val in zip(["SSID","BSSID","Ch","Signal","Enc","Clients"], row_data):
                    self.update_cell(key, col, val)
            except Exception:
                self.add_row(*row_data, key=key)

        @staticmethod
        def _signal_bars(dbm: int) -> str:
            if dbm >= -50: return "▂▄▆█"
            if dbm >= -65: return "▂▄▆░"
            if dbm >= -75: return "▂▄░░"
            return "▂░░░"


    # ─────────────────────────────────────────────────────────────────────────
    # NetworkMapWidget (ASCII topology)
    # ─────────────────────────────────────────────────────────────────────────

    class NetworkMapWidget(Static):
        """ASCII network topology diagram updated as hosts are discovered."""

        _hosts: list[str] = []

        def update_map(self, hosts: list[str], gateway: str = "?") -> None:
            self._hosts = hosts
            lines = [f"[bright_cyan]🌐 Gateway: {gateway}[/bright_cyan]"]
            for h in hosts[:16]:
                lines.append(f"  [green]└─ {h}[/green]")
            if len(hosts) > 16:
                lines.append(f"  [dim]... +{len(hosts)-16} more[/dim]")
            self.update("\n".join(lines))


else:
    # Stub classes for when textual is not installed
    class PacketStreamWidget: pass   # type: ignore
    class HostTableWidget: pass      # type: ignore
    class AttackStatusWidget: pass   # type: ignore
    class FindingsFeedWidget: pass   # type: ignore
    class WifiScanWidget: pass       # type: ignore
    class NetworkMapWidget: pass     # type: ignore
