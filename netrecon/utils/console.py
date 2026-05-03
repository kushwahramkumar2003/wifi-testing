"""
NetRecon — Rich Console Singleton & Theme
Centralized console instance with cyberpunk-inspired styling.

When the TUI is active (full-screen Live layout), all print_* functions
automatically route their output to the TUI's command log panel instead of
printing directly. This means every existing call site gets TUI integration
for free with zero changes.
"""

from rich.console import Console
from rich.theme import Theme
from rich.panel import Panel
from rich.text import Text
from rich.table import Table
import os

# ── Cyberpunk-inspired color theme ──────────────────────────────────────
NETRECON_THEME = Theme({
    "title":       "bold bright_cyan",
    "subtitle":    "dim cyan",
    "success":     "bold green",
    "error":       "bold red",
    "warning":     "bold yellow",
    "info":        "bold bright_blue",
    "highlight":   "bold magenta",
    "muted":       "dim white",
    "accent":      "bold bright_green",
    "danger":      "bold bright_red on dark_red",
    "header":      "bold bright_white on grey23",
    "key":         "bright_cyan",
    "value":       "white",
    "banner":      "bright_green",
    "prompt":      "bold bright_yellow",
})

# ── Singleton console ──────────────────────────────────────────────────
console = Console(theme=NETRECON_THEME)


def _tui_log(msg: str, style: str) -> bool:
    """Route message to TUI log if active. Returns True if TUI consumed it."""
    try:
        from netrecon.utils.tui import tui
        if tui.is_active:
            tui.log(msg, style=style)
            return True
    except Exception:
        pass
    return False


def print_banner():
    """Display the NetRecon ASCII banner with version info."""
    banner_path = os.path.join(os.path.dirname(__file__), "..", "data", "banner.txt")
    try:
        with open(banner_path, "r") as f:
            banner_text = f.read()
    except FileNotFoundError:
        banner_text = "  ██ NETRECON ██"

    banner = Text(banner_text, style="banner")
    panel = Panel(
        banner,
        title="[title]⚡ NetRecon v2.0 ⚡[/title]",
        subtitle="[subtitle]WiFi & Network Security Testing Toolkit[/subtitle]",
        border_style="bright_cyan",
        padding=(0, 2),
    )
    console.print(panel)
    console.print(
        "[muted]  ⚠  For authorized security testing only. Use responsibly.[/muted]\n"
    )


def print_section(title: str):
    """Print a styled section header."""
    if not _tui_log(f"━━━ {title} ━━━", "bold bright_cyan"):
        console.print(f"\n[title]━━━ {title} ━━━[/title]")


def print_success(message: str):
    """Print a success message."""
    if not _tui_log(f"✔ {message}", "bold bright_green"):
        console.print(f"[success]  ✔ {message}[/success]")


def print_error(message: str):
    """Print an error message."""
    if not _tui_log(f"✘ {message}", "bold bright_red"):
        console.print(f"[error]  ✘ {message}[/error]")


def print_warning(message: str):
    """Print a warning message."""
    if not _tui_log(f"⚠ {message}", "bold yellow"):
        console.print(f"[warning]  ⚠ {message}[/warning]")


def print_info(message: str):
    """Print an info message."""
    if not _tui_log(f"ℹ {message}", "bright_blue"):
        console.print(f"[info]  ℹ {message}[/info]")


def make_table(title: str, columns: list[tuple[str, str]]) -> Table:
    """Create a styled Rich table."""
    table = Table(
        title=f"[title]{title}[/title]",
        border_style="bright_cyan",
        header_style="bold bright_white on grey23",
        show_lines=True,
        padding=(0, 1),
    )
    for col_name, col_style in columns:
        table.add_column(col_name, style=col_style)
    return table


def confirm_action(message: str) -> bool:
    """Ask for confirmation before dangerous actions."""
    try:
        from netrecon.utils.tui import tui
        if tui.is_active:
            tui.suspend()
            try:
                console.print(f"\n[danger]  ⚠  WARNING: {message}[/danger]")
                response = console.input("[prompt]  → Proceed? (yes/no): [/prompt]")
                return response.strip().lower() in ("yes", "y")
            finally:
                tui.resume()
    except Exception:
        pass
    console.print(f"\n[danger]  ⚠  WARNING: {message}[/danger]")
    response = console.input("[prompt]  → Proceed? (yes/no): [/prompt]")
    return response.strip().lower() in ("yes", "y")
