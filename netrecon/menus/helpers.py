"""Shared helpers for menus — plain and TUI-aware variants.

TUI-aware variants (tui_ask_*, tui_select, tui_checkbox, tui_pause) call
tui.suspend() before any InquirerPy prompt and tui.resume() after so that
the Live full-screen layout doesn't fight with the prompt for the terminal.
"""
from InquirerPy import inquirer
from netrecon.utils.console import console


# ── Plain helpers (used outside TUI context) ──────────────────────────────

def pause():
    console.print("\n[muted]  Press Enter to continue...[/muted]")
    try:
        input()
    except (EOFError, KeyboardInterrupt):
        pass


def ask_text(msg, default=""):
    return inquirer.text(message=msg, default=str(default)).execute()


def ask_number(msg, default=0, mn=None, mx=None):
    return inquirer.number(
        message=msg, default=default, min_allowed=mn, max_allowed=mx
    ).execute()


def ask_confirm(msg, default=False):
    return inquirer.confirm(message=msg, default=default).execute()


# ── TUI-aware helpers (suspend Live → prompt → resume Live) ───────────────

def _tui():
    from netrecon.utils.tui import tui as _t
    return _t


def tui_pause():
    """Pause with TUI suspend/resume."""
    t = _tui()
    t.suspend()
    try:
        console.print("\n[muted]  Press Enter to continue...[/muted]")
        input()
    except (EOFError, KeyboardInterrupt):
        pass
    finally:
        t.resume()


def tui_ask_text(msg, default=""):
    """Suspend TUI, ask text, resume TUI."""
    t = _tui()
    t.suspend()
    try:
        return inquirer.text(message=msg, default=str(default)).execute()
    finally:
        t.resume()


def tui_ask_number(msg, default=0, mn=None, mx=None):
    """Suspend TUI, ask number, resume TUI."""
    t = _tui()
    t.suspend()
    try:
        return inquirer.number(
            message=msg, default=default, min_allowed=mn, max_allowed=mx
        ).execute()
    finally:
        t.resume()


def tui_ask_confirm(msg, default=False):
    """Suspend TUI, ask confirm, resume TUI."""
    t = _tui()
    t.suspend()
    try:
        return inquirer.confirm(message=msg, default=default).execute()
    finally:
        t.resume()


def tui_select(message, choices, **kwargs):
    """Suspend TUI, show select prompt, resume TUI."""
    t = _tui()
    t.suspend()
    try:
        return inquirer.select(
            message=message, choices=choices, pointer="❯", **kwargs
        ).execute()
    finally:
        t.resume()


def tui_checkbox(message, choices, **kwargs):
    """Suspend TUI, show checkbox prompt, resume TUI."""
    t = _tui()
    t.suspend()
    try:
        return inquirer.checkbox(
            message=message,
            choices=choices,
            pointer="❯",
            instruction="(↑↓ move, SPACE select, ENTER confirm)",
            **kwargs,
        ).execute()
    finally:
        t.resume()
