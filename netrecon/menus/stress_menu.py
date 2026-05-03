"""Stress test submenu — deauth flood, beacon flood, ARP flood."""
from InquirerPy import inquirer
from InquirerPy.separator import Separator
from netrecon.utils.console import console, print_section, print_error
from netrecon.menus.helpers import pause, ask_text, ask_number
from netrecon.core.session import session


def stress_menu():
    while True:
        console.print("\n[title]━━━ ⚡ STRESS TEST ━━━[/title]")
        console.print("[danger]  ⚠  FOR AUTHORIZED TESTING ONLY[/danger]")
        c = inquirer.select(
            message="Select:", pointer="❯", qmark="",
            choices=[
                {"name": "💀  Deauth Flood — broadcast on channel", "value": "deauth"},
                {"name": "📡  Beacon Flood — fake WiFi networks", "value": "beacon"},
                {"name": "🌊  ARP Flood — overwhelm target", "value": "arp"},
                Separator(),
                {"name": "⬅  Back", "value": "back"},
            ],
        ).execute()
        if c == "back":
            return
        {"deauth": _deauth, "beacon": _beacon, "arp": _arp}[c]()


def _deauth():
    print_section("Deauth Flood")
    ch = int(ask_number("Channel:", 6, 1, 165))
    iface = ask_text("Monitor interface:", session.get_monitor_iface())
    dur = int(ask_number("Duration (s):", 30, 5, 300))
    from netrecon.core.stress_engine import deauth_flood
    deauth_flood(iface, ch, dur)
    pause()


def _beacon():
    print_section("Beacon Flood")
    ch = int(ask_number("Channel:", 6, 1, 165))
    iface = ask_text("Monitor interface:", session.get_monitor_iface())
    count = int(ask_number("Fake SSIDs:", 50, 1, 500))
    dur = int(ask_number("Duration (s):", 30, 5))
    custom = ask_text("Custom SSIDs (comma-sep, blank=random):", "")
    ssids = [s.strip() for s in custom.split(",") if s.strip()] if custom else None
    from netrecon.core.stress_engine import beacon_flood
    beacon_flood(iface, ssids, ch, count, dur)
    pause()


def _arp():
    print_section("ARP Flood")
    target = ask_text("Target IP:")
    iface = ask_text("Interface:", "wlan0")
    dur = int(ask_number("Duration (s):", 30, 5))
    from netrecon.utils.validators import validate_ip
    if not validate_ip(target):
        print_error(f"Invalid IP: {target}"); pause(); return
    from netrecon.core.stress_engine import arp_flood
    arp_flood(iface, target, dur)
    pause()
