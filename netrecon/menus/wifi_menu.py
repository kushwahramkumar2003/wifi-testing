"""WiFi submenu — monitor mode, dongle select, deauth, handshake, channel, clients."""
from InquirerPy import inquirer
from InquirerPy.separator import Separator
from netrecon.utils.console import console, print_section, print_info, print_warning, print_error, print_success, make_table
from netrecon.menus.helpers import pause, ask_text, ask_number, ask_confirm
from netrecon.core.session import session


def wifi_menu():
    while True:
        # Show current status
        console.print(f"\n[muted]  {session.get_status_line()}[/muted]")
        console.print("[title]━━━ 📡 WIFI ━━━[/title]")
        c = inquirer.select(
            message="Select:", pointer="❯", qmark="",
            choices=[
                {"name": "🔌  Select WiFi Dongle", "value": "dongle"},
                {"name": "📶  Enable Monitor Mode", "value": "mon_on"},
                {"name": "📴  Disable Monitor Mode", "value": "mon_off"},
                Separator("── Attacks ──"),
                {"name": "💀  Deauth Attack", "value": "deauth"},
                {"name": "🤝  Capture Handshake", "value": "capture"},
                {"name": "📻  Set Channel", "value": "channel"},
                {"name": "👥  List Clients on AP", "value": "clients"},
                Separator("── Advanced ──"),
                {"name": "🔄  Deauth via aireplay-ng", "value": "deauth_air"},
                {"name": "🎯  Targeted Deauth (select from scan)", "value": "deauth_pick"},
                Separator(),
                {"name": "⬅  Back", "value": "back"},
            ],
        ).execute()
        if c == "back":
            return
        actions = {
            "dongle": _dongle, "mon_on": _mon_on, "mon_off": _mon_off,
            "deauth": _deauth, "capture": _capture, "channel": _channel,
            "clients": _clients, "deauth_air": _deauth_air, "deauth_pick": _deauth_pick,
        }
        actions[c]()


def _dongle():
    print_section("WiFi Dongle Selection")
    dongles = session.detect_wifi_dongles()
    if not dongles:
        print_warning("No wireless interfaces detected.")
        print_info("Plug in a WiFi dongle and retry.")
        pause(); return

    table = make_table("Detected WiFi Dongles", [
        ("#", "muted"), ("Interface", "key"), ("Driver", "value"),
        ("Chipset", "muted"), ("Mode", "accent"),
    ])
    choices = []
    for i, d in enumerate(dongles):
        mode_str = "[success]MONITOR[/success]" if d["mode"] == "monitor" else "[muted]managed[/muted]"
        table.add_row(str(i+1), d["name"], d["driver"], d["chipset"], mode_str)
        label = f"{d['name']} ({d['driver']}) [{d['mode']}]"
        choices.append({"name": label, "value": d["name"]})
    console.print(table)

    selected = inquirer.select(message="Select dongle:", choices=choices, pointer="❯").execute()
    session.original_interface = selected
    print_success(f"Selected: {selected}")
    # If already in monitor mode, track it
    for d in dongles:
        if d["name"] == selected and d["mode"] == "monitor":
            session.monitor_interface = selected
            session.is_monitor_active = True
            print_info("Already in monitor mode.")
    pause()


def _mon_on():
    print_section("Enable Monitor Mode")
    iface = session.original_interface or ask_text("Interface:", "wlan0")
    result = session.enable_monitor(iface)
    if result:
        print_info(f"Use: {result}")
    pause()


def _mon_off():
    print_section("Disable Monitor Mode")
    if session.is_monitor_active:
        session.disable_monitor()
    else:
        iface = ask_text("Monitor interface:", "wlan0mon")
        from netrecon.core.wifi_manager import disable_monitor
        disable_monitor(iface)
    pause()


def _deauth():
    print_section("Deauth Attack (Scapy)")
    ap = ask_text("AP BSSID (MAC):")
    target = ask_text("Target client MAC (blank=broadcast):", "ff:ff:ff:ff:ff:ff")
    count = int(ask_number("Frame count (0=infinite):", 10, 0))
    iface = ask_text("Monitor interface:", session.get_monitor_iface())
    interval = float(ask_number("Interval between frames (ms):", 100, 10, 5000)) / 1000

    from netrecon.utils.validators import validate_mac
    if not validate_mac(ap):
        print_error(f"Invalid MAC: {ap}"); pause(); return
    from netrecon.core.deauth import send_deauth
    send_deauth(iface, ap, target, count, interval)
    pause()


def _deauth_air():
    print_section("Deauth via aireplay-ng")
    ap = ask_text("AP BSSID:")
    target = ask_text("Target MAC (blank=broadcast):", "")
    count = int(ask_number("Deauth count:", 10, 1))
    iface = ask_text("Monitor interface:", session.get_monitor_iface())

    from netrecon.utils.validators import validate_mac
    if not validate_mac(ap):
        print_error(f"Invalid MAC: {ap}"); pause(); return
    from netrecon.core.deauth import send_deauth_aireplay
    send_deauth_aireplay(iface, ap, target or None, count)
    pause()


def _deauth_pick():
    """Scan networks first, pick a target, then deauth."""
    print_section("Targeted Deauth (Scan → Pick → Attack)")
    iface = ask_text("Monitor interface:", session.get_monitor_iface())
    dur = int(ask_number("Scan duration (s):", 10, 5, 60))

    from netrecon.core.wifi_manager import scan_networks
    nets = scan_networks(iface, dur)
    if not nets:
        print_warning("No networks found."); pause(); return

    # Let user pick AP
    ap_choices = []
    for n in nets:
        essid = n.get("essid", "").strip() or "<Hidden>"
        label = f"{essid}  ({n['bssid']})  CH:{n['channel']}  PWR:{n['power']}"
        ap_choices.append({"name": label, "value": n})
    ap_choices.append({"name": "⬅ Cancel", "value": None})

    selected = inquirer.select(message="Select target AP:", choices=ap_choices, pointer="❯").execute()
    if not selected:
        return

    ap_mac = selected["bssid"]
    ch = selected["channel"]
    print_info(f"Target: {selected.get('essid','')} ({ap_mac}) CH:{ch}")

    # Set channel
    session.set_channel(int(ch))

    # Scan clients
    if ask_confirm("Scan for clients first?", True):
        from netrecon.core.wifi_manager import scan_clients, display_clients
        clients = scan_clients(iface, ap_mac, int(ch), 10)
        if clients:
            display_clients(clients)
            # Pick target client
            cl_choices = [{"name": f"{c['station_mac']}  (pkts:{c['packets']})", "value": c["station_mac"]} for c in clients]
            cl_choices.append({"name": "Broadcast (all clients)", "value": "ff:ff:ff:ff:ff:ff"})
            target = inquirer.select(message="Target client:", choices=cl_choices).execute()
        else:
            target = "ff:ff:ff:ff:ff:ff"
            print_warning("No clients found, using broadcast.")
    else:
        target = "ff:ff:ff:ff:ff:ff"

    count = int(ask_number("Frame count (0=infinite):", 10, 0))
    from netrecon.core.deauth import send_deauth
    send_deauth(iface, ap_mac, target, count)
    pause()


def _capture():
    print_section("WPA Handshake Capture")
    ap = ask_text("Target AP BSSID:")
    ch = int(ask_number("Channel:", 6, 1, 165))
    iface = ask_text("Monitor interface:", session.get_monitor_iface())
    timeout = int(ask_number("Timeout (s):", 60, 10, 300))
    auto_deauth = ask_confirm("Auto-deauth to trigger handshake?", True)

    from netrecon.utils.validators import validate_mac
    if not validate_mac(ap):
        print_error(f"Invalid MAC: {ap}"); pause(); return
    from netrecon.core.handshake import capture_handshake
    capture_handshake(iface, ap, ch, timeout=timeout, deauth=auto_deauth)
    pause()


def _channel():
    iface = ask_text("Monitor interface:", session.get_monitor_iface())
    ch = int(ask_number("Channel:", 6, 1, 165))
    session.set_channel(ch)
    pause()


def _clients():
    print_section("Client Enumeration")
    ap = ask_text("AP BSSID:")
    ch = int(ask_number("Channel:", 6, 1, 165))
    iface = ask_text("Monitor interface:", session.get_monitor_iface())
    dur = int(ask_number("Duration (s):", 15, 5))

    from netrecon.utils.validators import validate_mac
    if not validate_mac(ap):
        print_error(f"Invalid MAC: {ap}"); pause(); return
    from netrecon.core.wifi_manager import scan_clients, display_clients
    results = scan_clients(iface, ap, ch, dur)
    if results:
        display_clients(results)
    else:
        print_warning("No clients found.")
    pause()
