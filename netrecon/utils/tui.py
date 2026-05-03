"""
NetRecon — Full-Screen Multi-Panel TUI Engine

Hacker-dashboard layout:
  ┌─ HEADER: app name, monitor status, timer, clock ───────────────────────┐
  │  📋 STEPS  │       MAIN CONTENT          │  📟 COMMAND LOG             │
  └─ FOOTER: status message + progress bar ───────────────────────────────┘

Usage pattern (suspend/resume around every InquirerPy prompt):
    tui.start("My Workflow", steps=["Step A", "Step B"])
    try:
        tui.set_step_running(0)
        tui.suspend(); val = inquirer.select(...).execute(); tui.resume()
        tui.set_step_done(0)
    finally:
        tui.stop()
"""

import threading
import time
from datetime import datetime, timedelta
from collections import deque
from typing import Optional, List

from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.console import Console, Group
from rich.align import Align
from rich.columns import Columns
from rich.theme import Theme
from rich import box

# ── Theme (mirrors console.py — no import to avoid circular deps) ─────────
_THEME = Theme({
    "title":     "bold bright_cyan",
    "subtitle":  "dim cyan",
    "success":   "bold green",
    "error":     "bold red",
    "warning":   "bold yellow",
    "info":      "bold bright_blue",
    "highlight": "bold magenta",
    "muted":     "dim white",
    "accent":    "bold bright_green",
    "danger":    "bold bright_red on dark_red",
    "header":    "bold bright_white on grey23",
    "key":       "bright_cyan",
    "value":     "white",
    "banner":    "bright_green",
    "prompt":    "bold bright_yellow",
})

# ── Step states ───────────────────────────────────────────────────────────
STEP_PENDING = "pending"
STEP_RUNNING = "running"
STEP_DONE    = "done"
STEP_FAILED  = "failed"
STEP_SKIPPED = "skipped"

_STEP_ICON = {
    STEP_PENDING: ("○", "dim white"),
    STEP_RUNNING: ("▶", "bold bright_cyan"),
    STEP_DONE:    ("✓", "bold bright_green"),
    STEP_FAILED:  ("✗", "bold bright_red"),
    STEP_SKIPPED: ("⊘", "dim white"),
}

_SPINNER = "⣾⣽⣻⢿⡿⣟⣯⣷"


class NetReconTUI:
    """Full-screen multi-panel TUI for NetRecon workflow execution."""

    def __init__(self):
        self._console = Console(theme=_THEME, stderr=False)
        self._live: Optional[Live] = None
        self._layout: Optional[Layout] = None
        self._lock = threading.Lock()

        self._active = False
        self._steps: List[dict] = []
        self._log_lines: deque = deque(maxlen=300)
        self._content = None
        self._status_msg = "Ready"
        self._progress_pct: Optional[float] = None
        self._start_time = time.time()
        self._title = "NetRecon"
        self._subtitle = ""
        self._spinner_idx = 0
        # Rate-limit panel updates: max 20 Hz to prevent thread flooding
        self._last_panel_update: float = 0.0
        self._MIN_UPDATE_INTERVAL: float = 0.05  # 50 ms

    # ── Public API ────────────────────────────────────────────────────────

    def start(self, title: str = "NetRecon", subtitle: str = "",
              steps: Optional[List[str]] = None):
        """Start the full-screen Live display with a clean terminal."""
        with self._lock:
            self._title = title
            self._subtitle = subtitle
            self._start_time = time.time()
            self._active = True
            self._log_lines.clear()
            self._content = None
            self._status_msg = "Initializing..."
            self._progress_pct = None
            self._steps = (
                [{"title": s, "state": STEP_PENDING, "detail": ""} for s in steps]
                if steps else []
            )

        # Clear terminal for a clean full-screen start
        self._console.clear()

        self._layout = self._build_layout()
        self._live = Live(
            self._layout,
            console=self._console,
            screen=True,
            refresh_per_second=4,   # Rich's own timer drives ALL screen updates
            auto_refresh=True,
        )
        self._live.start(refresh=False)  # Don't force immediate paint — timer will
        self._last_panel_update = 0.0

    def stop(self):
        """Stop Live and restore the terminal."""
        self._active = False
        if self._live:
            try:
                self._live.stop()
            except Exception:
                pass
            self._live = None
        self._layout = None

    def suspend(self):
        """Stop Live so InquirerPy can own the terminal."""
        if self._live and self._active:
            try:
                self._live.stop()
            except Exception:
                pass

    def resume(self):
        """Restart the same Live object after InquirerPy finishes."""
        if not self._active or not self._live:
            return
        try:
            self._layout = self._build_layout()
            self._live.renderable = self._layout
            self._live.start(refresh=False)  # Let auto-timer do first paint
        except Exception:
            try:
                self._live = Live(
                    self._layout,
                    console=self._console,
                    screen=True,
                    refresh_per_second=4,
                    auto_refresh=True,
                )
                self._live.start(refresh=False)
            except Exception:
                pass
        self._last_panel_update = 0.0

    # ── Step helpers ──────────────────────────────────────────────────────

    def set_steps(self, steps: List[str]):
        with self._lock:
            self._steps = [{"title": s, "state": STEP_PENDING, "detail": ""} for s in steps]
        self._refresh()

    def set_step_running(self, idx: int, detail: str = ""):
        with self._lock:
            for i, s in enumerate(self._steps):
                if s["state"] == STEP_RUNNING and i != idx:
                    self._steps[i]["state"] = STEP_DONE
            if 0 <= idx < len(self._steps):
                self._steps[idx]["state"] = STEP_RUNNING
                self._steps[idx]["detail"] = detail
        self._refresh()

    def set_step_done(self, idx: int, detail: str = ""):
        with self._lock:
            if 0 <= idx < len(self._steps):
                self._steps[idx]["state"] = STEP_DONE
                self._steps[idx]["detail"] = detail
        self._refresh()

    def set_step_failed(self, idx: int, detail: str = ""):
        with self._lock:
            if 0 <= idx < len(self._steps):
                self._steps[idx]["state"] = STEP_FAILED
                self._steps[idx]["detail"] = detail
        self._refresh()

    # ── Log helpers ───────────────────────────────────────────────────────

    def log(self, msg: str, style: str = "white"):
        """Append a timestamped line to the Command Log panel."""
        ts = datetime.now().strftime("%H:%M:%S")
        with self._lock:
            self._log_lines.append((ts, msg, style))
        self._refresh()

    def log_cmd(self, cmd):
        """Log a shell command with cyan highlight."""
        if isinstance(cmd, list):
            cmd = " ".join(str(c) for c in cmd)
        self.log(f"$ {cmd}", style="bold bright_cyan")

    def log_ok(self, msg: str):
        self.log(f"✓ {msg}", style="bold bright_green")

    def log_err(self, msg: str):
        self.log(f"✗ {msg}", style="bold bright_red")

    def log_warn(self, msg: str):
        self.log(f"⚠ {msg}", style="bold yellow")

    def log_info(self, msg: str):
        self.log(f"ℹ {msg}", style="bright_blue")

    # ── Content / status ──────────────────────────────────────────────────

    def set_content(self, renderable):
        """Replace the main center panel content."""
        with self._lock:
            self._content = renderable
        self._refresh()

    def set_status(self, msg: str, pct: Optional[float] = None):
        """Update the footer status bar text and optional progress %."""
        with self._lock:
            self._status_msg = msg
            self._progress_pct = pct
        self._refresh()

    def pipe_process(self, proc,
                     out_style: str = "white",
                     err_style: str = "yellow"):
        """Stream stdout/stderr of a Popen process to the log panel."""
        def _reader(stream, style):
            try:
                for line in iter(stream.readline, b""):
                    decoded = line.decode("utf-8", errors="replace").rstrip()
                    if decoded:
                        self.log(decoded, style)
            except Exception:
                pass

        if proc.stdout:
            threading.Thread(
                target=_reader, args=(proc.stdout, out_style), daemon=True
            ).start()
        if proc.stderr:
            threading.Thread(
                target=_reader, args=(proc.stderr, err_style), daemon=True
            ).start()

    @property
    def is_active(self) -> bool:
        return self._active

    # ── Internal layout ───────────────────────────────────────────────────

    def _refresh(self):
        """Update layout panel contents only.

        IMPORTANT: Do NOT call self._live.refresh() here.
        Rich's internal 4Hz auto-refresh timer drives all screen paints.
        Calling refresh() manually from background threads causes race
        conditions that appear as flickering.
        """
        if not (self._live and self._active and self._layout):
            return
        # Rate-limit: ignore updates that arrive faster than 50ms
        now = time.monotonic()
        if now - self._last_panel_update < self._MIN_UPDATE_INTERVAL:
            return
        self._last_panel_update = now
        try:
            self._spinner_idx = (self._spinner_idx + 1) % len(_SPINNER)
            self._layout["header"].update(self._render_header())
            self._layout["steps"].update(self._render_steps())
            self._layout["main"].update(self._render_main())
            self._layout["logs"].update(self._render_logs())
            self._layout["footer"].update(self._render_footer())
            # ← No self._live.refresh() — auto-timer handles screen output
        except Exception:
            pass

    def _build_layout(self) -> Layout:
        layout = Layout(name="root")
        layout.split_column(
            Layout(name="header", size=3),
            Layout(name="body"),
            Layout(name="footer", size=3),
        )
        layout["body"].split_row(
            Layout(name="steps", ratio=22),
            Layout(name="main",  ratio=52),
            Layout(name="logs",  ratio=26),
        )
        layout["header"].update(self._render_header())
        layout["steps"].update(self._render_steps())
        layout["main"].update(self._render_main())
        layout["logs"].update(self._render_logs())
        layout["footer"].update(self._render_footer())
        return layout

    # ── Panel renderers ───────────────────────────────────────────────────

    def _render_header(self) -> Panel:
        try:
            from netrecon.core.session import session
            mon_txt = (
                Text(f"● {session.monitor_interface}", style="bold bright_green")
                if session.is_monitor_active and session.monitor_interface
                else Text("○ NO MONITOR", style="bold bright_red")
            )
            ch_txt = (
                Text(f"  CH:{session.current_channel}", style="bright_cyan")
                if session.current_channel else Text("")
            )
        except Exception:
            mon_txt = Text("○ NO MONITOR", style="bold bright_red")
            ch_txt = Text("")

        elapsed = str(timedelta(seconds=int(time.time() - self._start_time)))
        clock   = datetime.now().strftime("%H:%M:%S")

        left = Text()
        left.append("◈ ", style="bold bright_cyan")
        left.append("NET", style="bold bright_cyan")
        left.append("RECON", style="bold white")
        left.append("  v2.0", style="dim white")
        if self._subtitle:
            left.append(f"  │  {self._subtitle}", style="dim cyan")

        right = Text(justify="right")
        right.append_text(mon_txt)
        right.append_text(ch_txt)
        right.append(f"   ⏱ {elapsed}   🕐 {clock}", style="dim white")

        return Panel(
            Columns([left, Align(right, align="right")]),
            style="bold on grey7",
            box=box.DOUBLE_EDGE,
            padding=(0, 1),
        )

    def _render_steps(self) -> Panel:
        # Snapshot under lock — prevents race with set_step_* calls
        with self._lock:
            steps_snapshot = [
                {"title": s["title"], "state": s["state"], "detail": s["detail"]}
                for s in self._steps
            ]
            spinner_char = _SPINNER[self._spinner_idx]

        grid = Table.grid(padding=(0, 1))
        grid.add_column(width=2)   # icon
        grid.add_column(width=3)   # number
        grid.add_column(no_wrap=True)  # title — fixed width prevents wrapping

        for i, step in enumerate(steps_snapshot):
            state = step["state"]
            raw_icon, icon_style = _STEP_ICON[state]
            icon = spinner_char if state == STEP_RUNNING else raw_icon

            title_style = {
                STEP_RUNNING: "bold bright_cyan",
                STEP_DONE:    "bold bright_green",
                STEP_FAILED:  "bold bright_red",
            }.get(state, "dim white")

            grid.add_row(
                Text(icon, style=icon_style),
                Text(f"{i+1}.", style="dim white"),
                Text(step["title"], style=title_style, overflow="ellipsis"),
            )
            if step["detail"] and state in (STEP_RUNNING, STEP_FAILED):
                # Truncate long detail lines to prevent step panel overflow
                detail = step["detail"][:28] + "…" if len(step["detail"]) > 28 else step["detail"]
                grid.add_row(
                    "", "",
                    Text(f"  ↳ {detail}", style="dim cyan", overflow="ellipsis"),
                )

        inner = (
            grid if steps_snapshot
            else Align(Text("No workflow active", style="dim white"),
                       align="center", vertical="middle")
        )
        return Panel(
            inner,
            title="[bold cyan]📋 STEPS[/bold cyan]",
            border_style="cyan",
            box=box.ROUNDED,
            padding=(1, 1),
        )

    def _render_main(self) -> Panel:
        # Snapshot content reference under lock — prevents mid-render mutation
        with self._lock:
            content = self._content
            title = self._title

        if content is None:
            content = Align(
                Group(
                    Text(""),
                    Text("  ◈  NetRecon — Network Security Toolkit", style="bold bright_cyan"),
                    Text(""),
                    Text("  Select a workflow from the main menu", style="dim white"),
                    Text("  Workflows → Network Stress Test  /  WiFi Password Test", style="dim cyan"),
                    Text(""),
                    Text("  FOR AUTHORIZED TESTING ONLY", style="bold bright_red"),
                ),
                align="center",
                vertical="middle",
            )
        else:
            # Align to top so tables don't push footer down when they grow
            content = Align(content, align="left", vertical="top")

        return Panel(
            content,
            title=f"[bold white]{title}[/bold white]",
            border_style="bright_cyan",
            box=box.ROUNDED,
            padding=(0, 1),   # reduced padding gives table more vertical space
        )

    def _render_logs(self) -> Panel:
        # Snapshot log lines under lock — prevents race with pipe_process threads
        with self._lock:
            lines = list(self._log_lines)[-50:]  # last 50 lines

        # Calculate available log panel width from terminal size
        term_width = self._console.size.width
        # logs panel is ~26% of terminal width, minus borders and timestamp col
        log_panel_w = max(20, int(term_width * 0.26) - 14)

        grid = Table.grid(padding=(0, 1))
        grid.add_column(width=8, style="dim white", no_wrap=True)   # timestamp
        grid.add_column(max_width=log_panel_w, overflow="ellipsis", no_wrap=True)  # message

        for ts, msg, style in lines:
            # Strip ANSI escape codes / control chars that break layout
            clean = msg.replace("\r", "").replace("\x1b", "")
            grid.add_row(
                Text(ts, style="dim white"),
                Text(clean, style=style),
            )

        return Panel(
            grid,
            title="[bold yellow]📟 COMMAND LOG[/bold yellow]",
            border_style="yellow",
            box=box.ROUNDED,
            padding=(0, 1),
        )

    def _render_footer(self) -> Panel:
        # Snapshot under lock
        with self._lock:
            status_msg = self._status_msg
            pct = self._progress_pct

        left = Text()
        left.append("  STATUS ", style="bold black on bright_cyan")
        left.append(f"  {status_msg}", style="white")

        right = Text(justify="right")
        if pct is not None:
            pct_int = max(0, min(100, int(pct)))
            filled = pct_int // 5
            bar = "█" * filled + "░" * (20 - filled)
            right.append(f"{bar} {pct_int}%  ", style="bright_cyan")
        right.append("[Ctrl+C=cancel]", style="dim white")

        return Panel(
            Columns([left, Align(right, align="right")]),
            style="on grey7",
            box=box.HORIZONTALS,
            padding=(0, 0),
        )


# ── Global singleton ──────────────────────────────────────────────────────
tui = NetReconTUI()
