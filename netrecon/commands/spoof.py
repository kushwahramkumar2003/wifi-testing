"""
NetRecon — `spoof mac` CLI command
Full MAC identity manipulation with rich live UI and detailed help text.
"""

from __future__ import annotations

import time
from typing import Optional

import typer
from typing_extensions import Annotated
from rich.columns import Columns
from rich.panel import Panel
from rich.table import Table
from rich.live import Live
from rich.text import Text
from rich import box

from netrecon.utils.console import (
    console, make_table, print_error, print_info,
    print_section, print_success, print_warning, confirm_action,
)
from netrecon.utils.root_check import require_root

app = typer.Typer(
    name="spoof",
    help="🎭  MAC & identity spoofing — random, vendor, clone, cycle, restore",
    no_args_is_help=True,
)


# ─────────────────────────────────────────────────────────────────────────────
# Shared UI helpers
# ─────────────────────────────────────────────────────────────────────────────

def _render_mac_panel(spoofer, old_mac: str, new_mac: str, mode: str) -> Panel:
    """Build the confirmation panel shown after a successful MAC change."""
    from netrecon.modules.mac_spoofer import lookup_vendor

    t = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
    t.add_column("Field", style="bright_cyan", no_wrap=True)
    t.add_column("Value", style="bold white")

    old_vendor = lookup_vendor(old_mac)
    new_vendor = lookup_vendor(new_mac)

    t.add_row("Interface",    spoofer.interface)
    t.add_row("Mode",         f"[bold magenta]{mode}[/bold magenta]")
    t.add_row("Original MAC", f"{old_mac}  [dim]({old_vendor})[/dim]")
    t.add_row("New MAC",      f"[bold green]{new_mac}[/bold green]  [dim]({new_vendor})[/dim]")
    t.add_row("Auto-Restore", "[green]✔ Enabled[/green] (atexit + SIGTERM)")

    return Panel(
        t,
        title="[bold bright_cyan]🎭 MAC Spoofer — NetRecon v2.0[/bold bright_cyan]",
        border_style="bright_cyan",
        padding=(1, 2),
    )


def _render_info_panel(info: dict) -> Panel:
    """Build the status panel for --info."""
    from netrecon.modules.mac_spoofer import lookup_vendor

    t = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
    t.add_column("Field", style="bright_cyan", no_wrap=True)
    t.add_column("Value", style="white")

    cur = info["current_mac"]
    cur_vendor = lookup_vendor(cur) if cur != "N/A" else "Unknown"

    t.add_row("Interface",     info["interface"])
    t.add_row("Current MAC",   f"[bold]{cur}[/bold]  [dim]({cur_vendor})[/dim]")
    t.add_row("Original MAC",  info["original_mac"])
    t.add_row("Permanent MAC", info["permanent_mac"])
    t.add_row("Cycling",       "[green]Active[/green]" if info["cycling"] else "[dim]Off[/dim]")
    if info["cycling"]:
        t.add_row("Cycle Interval", f"{info['cycle_interval']}s")

    return Panel(
        t,
        title="[bold bright_cyan]📋 Interface Identity — NetRecon v2.0[/bold bright_cyan]",
        border_style="bright_cyan",
        padding=(1, 2),
    )


# ─────────────────────────────────────────────────────────────────────────────
# `netrecon spoof mac`
# ─────────────────────────────────────────────────────────────────────────────

@app.command("mac")
def mac_spoof(
    interface: Annotated[str, typer.Option("-i", "--interface",
        help="Network interface to spoof (e.g. wlan0, eth0)")] = "wlan0",

    random: Annotated[bool, typer.Option("--random", "-r",
        help=(
            "Generate a fully random MAC address.\n\n"
            "Example: netrecon --cli spoof mac -i wlan0 --random\n"
            "Sets the LA (locally-administered) bit so the address is clearly\n"
            "not a real hardware OUI — good practice in lab environments."
        ))] = False,

    vendor: Annotated[Optional[str], typer.Option("--vendor", "-V",
        help=(
            "Spoof with a real vendor OUI prefix.\n\n"
            "Example: netrecon --cli spoof mac -i wlan0 --vendor Apple\n"
            "Makes your card appear as an Apple device on the network.\n"
            "Useful before Evil Twin or ARP spoof to blend in with legit devices.\n"
            "Use --list-vendors to see available options."
        ))] = None,

    address: Annotated[Optional[str], typer.Option("--address", "-a",
        help=(
            "Set an exact MAC address.\n\n"
            "Example: netrecon --cli spoof mac -i wlan0 --address DE:AD:BE:EF:CA:FE\n"
            "Format: XX:XX:XX:XX:XX:XX (colon-separated hex pairs).\n"
            "Useful when you need to impersonate a specific known device."
        ))] = None,

    clone: Annotated[Optional[str], typer.Option("--clone", "-c",
        help=(
            "Clone the MAC address of a discovered host via ARP.\n\n"
            "Example: netrecon --cli spoof mac -i eth0 --clone 192.168.1.5\n"
            "Resolves the target IP to its MAC using the kernel ARP table or a\n"
            "live Scapy ARP probe, then applies that MAC to your interface.\n"
            "⚠ Both you and the target will share the same MAC — use carefully."
        ))] = None,

    restore: Annotated[bool, typer.Option("--restore",
        help=(
            "Restore the original hardware MAC address.\n\n"
            "Example: netrecon --cli spoof mac -i wlan0 --restore\n"
            "Tries in order: saved session record → ethtool permanent address.\n"
            "Always run this after a pentest session to clean up."
        ))] = False,

    info: Annotated[bool, typer.Option("--info",
        help=(
            "Show current vs original MAC with vendor lookup.\n\n"
            "Example: netrecon --cli spoof mac -i wlan0 --info\n"
            "No changes are made — read-only status display."
        ))] = False,

    cycle: Annotated[bool, typer.Option("--cycle",
        help=(
            "Continuously rotate the MAC every --interval seconds.\n\n"
            "Example: netrecon --cli spoof mac -i wlan0 --cycle --interval 30\n"
            "Useful for IDS/IPS evasion: each time window shows a different MAC.\n"
            "Pair with --vendor to cycle within one vendor's OUI space.\n"
            "Press Ctrl+C to stop and auto-restore the original MAC."
        ))] = False,

    interval: Annotated[int, typer.Option("--interval",
        help="Seconds between MAC rotations (used with --cycle, minimum 5)."
    )] = 30,

    list_vendors: Annotated[bool, typer.Option("--list-vendors",
        help=(
            "Print all vendor names available for --vendor.\n\n"
            "Example: netrecon --cli spoof mac --list-vendors\n"
            "Shows all entries in the OUI database bundled with NetRecon."
        ))] = False,

    persist: Annotated[bool, typer.Option("--persist",
        help=(
            "Write a udev rule so the spoofed MAC survives reboots.\n\n"
            "Example: netrecon --cli spoof mac -i wlan0 --vendor Apple --persist\n"
            "Writes to /etc/udev/rules.d/72-mac-spoof-<iface>.rules\n"
            "⚠ Requires root. Remove with --unpersist."
        ))] = False,

    unpersist: Annotated[bool, typer.Option("--unpersist",
        help="Remove the persistent udev MAC rule for this interface."
    )] = False,
):
    """🎭 Spoof, clone, cycle, or restore a network interface MAC address.

    \b
    QUICK EXAMPLES
    ──────────────
      Random MAC (LA-bit set, safe for labs):
        sudo netrecon --cli spoof mac -i wlan0 --random

      Look like an Apple device:
        sudo netrecon --cli spoof mac -i wlan0 --vendor Apple

      Look like a Samsung phone:
        sudo netrecon --cli spoof mac -i wlan0 --vendor Samsung_Mobile

      Set an exact address:
        sudo netrecon --cli spoof mac -i wlan0 --address DE:AD:BE:EF:CA:FE

      Clone a victim on the LAN:
        sudo netrecon --cli spoof mac -i eth0 --clone 192.168.1.5

      Rotate every 60 seconds (evasion):
        sudo netrecon --cli spoof mac -i wlan0 --cycle --interval 60 --vendor Cisco

      Show current/original info:
        netrecon --cli spoof mac -i wlan0 --info

      Restore to hardware MAC:
        sudo netrecon --cli spoof mac -i wlan0 --restore

      Make Apple spoof survive reboot:
        sudo netrecon --cli spoof mac -i wlan0 --vendor Apple --persist

    \b
    ⚠  LEGAL: For authorized testing only. MAC spoofing on unauthorized
       networks may violate local laws and network policies.
    """
    from netrecon.modules.mac_spoofer import MACSpoofer, get_vendor_list

    # ── --list-vendors (no root needed) ──────────────────────────────────────
    if list_vendors:
        vendors = get_vendor_list()
        print_section("Available Vendors for --vendor")
        # Display in 3-column layout
        cols = [Text(v, style="bright_cyan") for v in vendors]
        console.print(Columns(cols, equal=True, expand=False))
        print_info(f"Total: {len(vendors)} vendors. Usage: --vendor \"Apple\"")
        return

    # ── --info (no root needed) ───────────────────────────────────────────────
    if info:
        spoofer = MACSpoofer(interface)
        console.print(_render_info_panel(spoofer.get_info()))
        return

    # ── All write operations require root ─────────────────────────────────────
    require_root()
    spoofer = MACSpoofer(interface)
    old_mac = spoofer.get_info()["current_mac"]

    # ── --restore ─────────────────────────────────────────────────────────────
    if restore:
        print_section("Restoring Original MAC")
        try:
            ok = spoofer.restore()
            if ok:
                new_info = spoofer.get_info()
                print_success(f"Restored: {new_info['current_mac']} ({new_info['vendor']})")
            else:
                print_error("Restore failed — MAC may not have changed.")
        except RuntimeError as e:
            print_error(str(e))
        return

    # ── --unpersist ───────────────────────────────────────────────────────────
    if unpersist:
        removed = spoofer.remove_udev_rule()
        if removed:
            print_success(f"Removed persistent udev rule for {interface}.")
        else:
            print_warning(f"No persistent udev rule found for {interface}.")
        return

    # ── Determine the spoof mode ──────────────────────────────────────────────
    new_mac: Optional[str] = None
    mode = ""

    if address:
        # Validate before proceeding
        from netrecon.modules.mac_spoofer import validate_mac
        if not validate_mac(address):
            print_error(f"Invalid MAC format: '{address}'. Use XX:XX:XX:XX:XX:XX")
            raise typer.Exit(1)
        if not confirm_action(f"Set MAC on {interface} to {address}?"):
            raise typer.Exit(0)
        new_mac = spoofer.spoof_address(address) and address.upper()
        mode = "Exact Address"

    elif clone:
        print_info(f"Resolving MAC for {clone} via ARP …")
        with console.status(f"[bright_cyan]Probing {clone}…[/bright_cyan]"):
            try:
                new_mac = spoofer.spoof_clone(clone)
                mode = f"Clone of {clone}"
            except RuntimeError as e:
                print_error(str(e))
                raise typer.Exit(1)

    elif vendor:
        try:
            new_mac = spoofer.spoof_vendor(vendor)
            mode = f"Vendor: {vendor}"
        except ValueError as e:
            print_error(str(e))
            raise typer.Exit(1)

    elif random:
        new_mac = spoofer.spoof_random()
        mode = "Random (LA-bit set)"

    elif cycle:
        # Cycling mode — runs until Ctrl+C
        _run_cycle_mode(spoofer, interval, vendor)
        return

    else:
        # No flag — show info
        console.print(_render_info_panel(spoofer.get_info()))
        console.print("[dim]  Tip: use --random, --vendor, --address, --clone, --restore, or --cycle[/dim]")
        return

    # ── Show result panel ─────────────────────────────────────────────────────
    if new_mac:
        console.print(_render_mac_panel(spoofer, old_mac, new_mac, mode))

        if persist:
            ok = spoofer.install_udev_rule(new_mac)
            if ok:
                print_success(f"Persistent udev rule written for {interface}.")
            else:
                print_warning("Could not write udev rule — check permissions.")
    else:
        print_error("MAC change could not be verified.")


# ─────────────────────────────────────────────────────────────────────────────
# Cycling mode helper (runs in foreground until Ctrl+C)
# ─────────────────────────────────────────────────────────────────────────────

def _run_cycle_mode(spoofer, interval: int, vendor: Optional[str]) -> None:
    """Run MAC cycling with a live Rich display until interrupted."""
    from netrecon.modules.mac_spoofer import lookup_vendor

    console.print(Panel(
        f"[bold]Interface:[/bold] {spoofer.interface}\n"
        f"[bold]Interval:[/bold]  {interval}s\n"
        f"[bold]Vendor:[/bold]    {vendor or 'Random'}\n\n"
        "[dim]Press Ctrl+C to stop and restore original MAC.[/dim]",
        title="[bold bright_cyan]🔄 MAC Cycling Mode[/bold bright_cyan]",
        border_style="bright_cyan",
    ))

    spoofer.start_cycling(interval=interval, vendor=vendor)
    cycle_count = 0
    start = time.time()

    history: list[tuple[str, str, str]] = []  # (time, mac, vendor)

    table = Table(
        title="[bold bright_cyan]MAC Rotation History[/bold bright_cyan]",
        box=box.ROUNDED,
        border_style="bright_cyan",
        show_header=True,
        header_style="bold white on grey23",
    )
    table.add_column("#",        style="dim", width=4)
    table.add_column("Time",     style="cyan", width=10)
    table.add_column("MAC",      style="bold bright_green", width=20)
    table.add_column("Vendor",   style="white", width=20)
    table.add_column("Elapsed",  style="dim", width=10)

    try:
        with Live(table, refresh_per_second=2, console=console) as live:
            prev_mac = spoofer.get_info()["current_mac"]
            while True:
                time.sleep(0.5)
                cur = spoofer.get_info()["current_mac"]
                if cur != prev_mac:
                    cycle_count += 1
                    elapsed = f"{time.time() - start:.0f}s"
                    ts = time.strftime("%H:%M:%S")
                    v = lookup_vendor(cur)
                    history.append((ts, cur, v))

                    # Rebuild table each cycle (Rich Live refreshes it)
                    new_table = Table(
                        title="[bold bright_cyan]MAC Rotation History[/bold bright_cyan]",
                        box=box.ROUNDED, border_style="bright_cyan",
                        show_header=True, header_style="bold white on grey23",
                    )
                    new_table.add_column("#",      style="dim",              width=4)
                    new_table.add_column("Time",   style="cyan",             width=10)
                    new_table.add_column("MAC",    style="bold bright_green",width=20)
                    new_table.add_column("Vendor", style="white",            width=20)
                    new_table.add_column("Elapsed",style="dim",              width=10)
                    for i, (t_, m, vn) in enumerate(history[-20:], 1):
                        new_table.add_row(str(i), t_, m, vn, elapsed)

                    live.update(new_table)
                    prev_mac = cur

    except KeyboardInterrupt:
        pass
    finally:
        spoofer.stop_cycling()
        console.print(f"\n[yellow]Cycling stopped. Rotated {cycle_count} times.[/yellow]")
        ok = spoofer.restore()
        if ok:
            info = spoofer.get_info()
            print_success(f"Original MAC restored: {info['current_mac']}")
        else:
            print_warning("Could not auto-restore MAC. Run: netrecon --cli spoof mac -i {spoofer.interface} --restore")
