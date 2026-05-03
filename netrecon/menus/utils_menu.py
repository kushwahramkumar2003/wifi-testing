"""Utils submenu — interfaces, MAC, tool check, reports."""
import os
import shutil
from InquirerPy import inquirer
from InquirerPy.separator import Separator
from netrecon.utils.console import console, print_section, print_info, print_warning, print_error, print_success, make_table
from netrecon.menus.helpers import pause, ask_text, ask_confirm


def utils_menu():
    while True:
        console.print("\n[title]━━━ 🛠 UTILS ━━━[/title]")
        c = inquirer.select(
            message="Select:", pointer="❯", qmark="",
            choices=[
                {"name": "🔌  Network Interfaces", "value": "ifaces"},
                {"name": "🎭  MAC Changer", "value": "mac"},
                {"name": "✅  Dependency Check", "value": "check"},
                {"name": "📄  Saved Reports", "value": "reports"},
                Separator(),
                {"name": "⬅  Back", "value": "back"},
            ],
        ).execute()
        if c == "back":
            return
        {"ifaces": _ifaces, "mac": _mac, "check": _check, "reports": _reports}[c]()


def _ifaces():
    print_section("Network Interfaces")
    from netrecon.utils.interface import display_interfaces, get_default_gateway, get_wireless_interfaces
    display_interfaces()
    gw = get_default_gateway()
    if gw: print_info(f"Gateway: {gw}")
    wl = get_wireless_interfaces()
    if wl: print_info(f"Wireless: {', '.join(wl)}")
    pause()


def _mac():
    print_section("MAC Changer")
    action = inquirer.select(message="Action:", choices=[
        {"name": "👁  Show current", "value": "show"},
        {"name": "🎲  Randomize", "value": "random"},
        {"name": "✏️   Set specific", "value": "set"},
        {"name": "♻️   Restore original", "value": "restore"},
    ]).execute()
    iface = ask_text("Interface:", "wlan0")
    from netrecon.utils.mac_changer import get_current_mac, change_mac, restore_mac
    if action == "show":
        print_info(f"MAC: {get_current_mac(iface) or 'N/A'}")
    elif action == "random":
        change_mac(iface)
    elif action == "set":
        new = ask_text("New MAC (AA:BB:CC:DD:EE:FF):")
        from netrecon.utils.validators import validate_mac
        if validate_mac(new): change_mac(iface, new)
        else: print_error(f"Invalid: {new}")
    elif action == "restore":
        restore_mac(iface)
    pause()


def _check():
    print_section("Dependency Check")
    required = {"aircrack-ng": "WPA", "airmon-ng": "Monitor", "airodump-ng": "WiFi scan",
                 "aireplay-ng": "Injection", "hashcat": "Hashes", "iw": "Wireless",
                 "iwconfig": "Config", "ip": "Network", "python3": "Runtime"}
    optional = {"john": "Passwords", "nmap": "Scanning", "macchanger": "MAC spoof",
                "tshark": "Packets", "hcxpcapngtool": "Converter", "curl": "Downloads"}

    t1 = make_table("Required", [("Tool", "key"), ("Status", "value"), ("For", "muted")])
    for tool, desc in required.items():
        s = "[success]✔[/success]" if shutil.which(tool) else "[error]✘[/error]"
        t1.add_row(tool, s, desc)
    console.print(t1)

    t2 = make_table("Optional", [("Tool", "key"), ("Status", "value"), ("For", "muted")])
    for tool, desc in optional.items():
        s = "[success]✔[/success]" if shutil.which(tool) else "[warning]○[/warning]"
        t2.add_row(tool, s, desc)
    console.print(t2)

    pkgs = ["scapy", "typer", "rich", "psutil", "InquirerPy"]
    t3 = make_table("Python", [("Package", "key"), ("Status", "value")])
    for p in pkgs:
        try: __import__(p); t3.add_row(p, "[success]✔[/success]")
        except ImportError: t3.add_row(p, "[error]✘[/error]")
    console.print(t3)
    pause()


def _reports():
    print_section("Reports")
    d = "./output"
    if not os.path.exists(d):
        print_warning("No output directory."); pause(); return
    files = sorted(f for f in os.listdir(d) if f.endswith((".json", ".txt", ".cap")))
    if not files:
        print_warning("No reports yet."); pause(); return
    t = make_table("Saved Reports", [("#", "muted"), ("File", "key"), ("Size", "muted")])
    for i, f in enumerate(files, 1):
        sz = os.path.getsize(os.path.join(d, f))
        t.add_row(str(i), f, f"{sz/1024:.1f}KB" if sz > 1024 else f"{sz}B")
    console.print(t)
    pause()
