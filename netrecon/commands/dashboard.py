"""
Read-only dashboard and session replay commands.
"""

from __future__ import annotations

import time
import typer
from rich.table import Table
from typing_extensions import Annotated

from netrecon.config_manager import config_manager
from netrecon.core.session import session as runtime_session
from netrecon.utils.console import console, print_error, print_info, print_section
from netrecon.utils.interface import get_default_gateway, get_interfaces, get_wireless_capabilities
from netrecon.utils.reporter import list_sessions, load_session, record_to_session_summary
from netrecon.utils.tui import tui

app = typer.Typer(
    name="dashboard",
    help="🖥 Read-only dashboard and session replay",
    no_args_is_help=True,
)


def _build_snapshot_table() -> Table:
    cfg = config_manager.get()
    iface = cfg.get("interface", "wlan0")
    try:
        interfaces = get_interfaces()
    except Exception:
        interfaces = []
    try:
        caps = get_wireless_capabilities(iface)
    except Exception:
        caps = {"channels_24ghz": [], "channels_5ghz": []}
    try:
        gateway = get_default_gateway() or "n/a"
    except Exception:
        gateway = "n/a"
    sessions = list_sessions()[:5]

    table = Table.grid(padding=(0, 1))
    table.add_column(style="bright_cyan", width=22)
    table.add_column(style="white")
    table.add_row("Interface", iface)
    table.add_row("Gateway", gateway)
    table.add_row("Monitor Active", "yes" if runtime_session.is_monitor_active else "no")
    table.add_row("2.4 GHz Channels", ", ".join(map(str, caps["channels_24ghz"])) or "n/a")
    table.add_row("5 GHz Channels", ", ".join(map(str, caps["channels_5ghz"])) or "n/a")
    table.add_row("Known Interfaces", ", ".join(item["name"] for item in interfaces) or "n/a")
    table.add_row("Recent Sessions", ", ".join(item["session_id"] for item in sessions) or "none")
    return table


@app.command("show")
def show(
    refresh_seconds: Annotated[int, typer.Option("--refresh", help="Live refresh duration in seconds")] = 0,
):
    """Show a read-only dashboard snapshot."""
    print_section("Dashboard Snapshot")
    if refresh_seconds <= 0:
        console.print(_build_snapshot_table())
        return

    tui.start("Dashboard", subtitle="Read-only snapshot", steps=["Collect state", "Render snapshot", "Exit"])
    try:
        tui.set_step_running(0, "Reading local runtime state")
        for second in range(refresh_seconds):
            tui.set_step_done(0, "State collected")
            tui.set_step_running(1, "Rendering dashboard")
            tui.set_content(_build_snapshot_table())
            tui.set_status(f"Refreshing snapshot ({second + 1}/{refresh_seconds})", pct=((second + 1) / refresh_seconds) * 100)
            tui.log_info("Dashboard refresh complete")
            time.sleep(1)
        tui.set_step_done(1, "Rendered")
        tui.set_step_done(2, "Complete")
    finally:
        tui.stop()


@app.command("replay")
def replay(
    session_id: Annotated[str | None, typer.Argument(help="Session id", show_default=False)] = None,
    latest: Annotated[bool, typer.Option("--latest", help="Replay the latest session")] = False,
):
    """Replay a saved session timeline inside the current Rich TUI."""
    raw_session = load_session(session_id=session_id, latest=latest)
    if not raw_session:
        print_error("No matching session found")
        raise typer.Exit(1)

    report = record_to_session_summary(raw_session)
    timeline = report.get("timeline", [])
    tui.start("Session Replay", subtitle=report["session_id"], steps=["Load session", "Replay events", "Summary"])
    try:
        tui.set_step_running(0, "Loading session")
        tui.set_content(_build_replay_summary(report))
        tui.set_status("Loaded session", pct=10)
        time.sleep(0.3)
        tui.set_step_done(0, "Loaded")
        tui.set_step_running(1, f"{len(timeline)} event(s)")
        for index, event in enumerate(timeline, start=1):
            tui.log(f"{event.get('timestamp')} | {event.get('module')} | {event.get('action')} | {event.get('result')}", "bright_blue")
            tui.set_status("Replaying timeline", pct=10 + (index / max(1, len(timeline))) * 70)
            time.sleep(0.2)
        tui.set_step_done(1, "Replay complete")
        tui.set_step_running(2, "Rendering summary")
        tui.set_content(_build_replay_summary(report))
        tui.set_status("Replay complete", pct=100)
        tui.set_step_done(2, "Done")
        time.sleep(1.2)
    finally:
        tui.stop()


def _build_replay_summary(report: dict) -> Table:
    table = Table(title=f"Session {report['session_id']}", border_style="bright_cyan")
    table.add_column("Field", style="bright_cyan")
    table.add_column("Value", style="white")
    table.add_row("Type", report["attack_type"])
    table.add_row("Status", report["status"])
    table.add_row("Score", str(report["score"]))
    table.add_row("Hosts", str(report["summary"]["host_count"]))
    table.add_row("Open Ports", str(report["summary"]["port_count"]))
    table.add_row("WiFi Networks", str(report["summary"]["wifi_count"]))
    findings = "\n".join(f"[{item['severity']}] {item['message']}" for item in report["findings"][:6])
    table.add_row("Findings", findings or "none")
    return table


@app.command("launch")
def launch(
    compact:    Annotated[bool, typer.Option("--compact",  help="Minimal 2-pane view")] = False,
    session_id: Annotated[str | None, typer.Option("--session", help="Session ID label")] = None,
):
    """🚀 Launch the full-screen Textual hacker TUI dashboard.

    \\b
    KEYBINDINGS  q=Quit  Tab=Next pane  F1-F4=Jump to pane
    \\b
    REQUIRES     pip install textual
    """
    from netrecon.tui.app import run_dashboard
    run_dashboard(session_id=session_id or "", compact=compact)

