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
                {"name": "🧬  PMKID Capture", "value": "pmkid"},
                {"name": "🔐  WPS Scan / Attack", "value": "wps"},
                {"name": "📡  Probe Request Harvester", "value": "probe"},
                {"name": "🕵️   Hidden SSID Uncloaker", "value": "uncloak"},
                {"name": "🛡️   Beacon Security Audit", "value": "beacon"},
                {"name": "🐉  WPA3 Dragonblood Research", "value": "dragon"},
                {"name": "📤  Management Frame Injection", "value": "mgmt"},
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
            "pmkid": _pmkid, "wps": _wps, "probe": _probe_harvest,
            "uncloak": _uncloak, "beacon": _beacon_audit,
            "dragon": _dragonblood, "mgmt": _mgmt_inject,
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


def _pmkid():
    print_section("PMKID Clientless Capture")
    bssid = ask_text("Target AP BSSID:")
    iface = ask_text("Monitor interface:", session.get_monitor_iface())
    timeout = int(ask_number("Capture timeout (s):", 60, 10, 600))
    do_crack = ask_confirm("Run hashcat after extraction?", False)
    wordlist = ask_text("Wordlist path:", "wordlists/rockyou.txt") if do_crack else None
    from netrecon.commands.wifi import pmkid
    try:
        pmkid(bssid=bssid, interface=iface, timeout=timeout, crack_enabled=do_crack, wordlist=wordlist)
    except Exception as exc:
        print_error(str(exc))
    pause()


def _wps():
    print_section("WPS Scan / Attack")
    mode = inquirer.select(
        message="WPS action:",
        choices=[
            {"name": "Scan WPS APs with wash", "value": "scan"},
            {"name": "Pixie Dust attack", "value": "pixie"},
            {"name": "Smart attack (Pixie then PIN)", "value": "smart"},
            {"name": "PIN brute-force", "value": "brute"},
            {"name": "Cancel", "value": "cancel"},
        ],
        pointer="❯",
    ).execute()
    if mode == "cancel":
        return
    iface = ask_text("Monitor interface:", session.get_monitor_iface())
    if mode == "scan":
        from netrecon.modules.wps_attacker import WPSAttacker
        try:
            targets = WPSAttacker(iface).scan(int(ask_number("Timeout (s):", 30, 5, 180)))
            table = make_table("WPS Targets", [("BSSID", "key"), ("CH", "accent"), ("WPS", "warning"), ("Locked", "value"), ("ESSID", "value")])
            for t in targets:
                table.add_row(t["bssid"], str(t["channel"]), str(t["wps_version"]), str(t["locked"]), t["essid"])
            console.print(table)
        except Exception as exc:
            print_error(str(exc))
        pause(); return
    bssid = ask_text("Target BSSID:")
    delay = float(ask_number("PIN delay seconds:", 1, 1, 30))
    if not ask_confirm("WPS attacks may lock or destabilize some APs. Continue?", False):
        return
    from netrecon.modules.wps_attacker import WPSAttacker
    attacker = WPSAttacker(iface)
    try:
        if mode == "pixie":
            result = attacker.pixie_dust(bssid, on_output=lambda l: console.print(f"[dim]{l}[/dim]"))
        elif mode == "smart":
            result = attacker.pin_smart(bssid, delay=delay, on_output=lambda l: console.print(f"[dim]{l}[/dim]"))
        else:
            result = attacker.pin_bruteforce(bssid, delay=delay, on_output=lambda l: console.print(f"[dim]{l}[/dim]"))
        if result.get("success"):
            print_success(f"PIN={result.get('pin') or '?'} PSK={result.get('psk') or '?'}")
        else:
            print_warning("No PIN/PSK recovered.")
    except Exception as exc:
        print_error(str(exc))
    pause()


def _probe_harvest():
    print_section("Probe Request Harvester")
    iface = ask_text("Monitor interface:", session.get_monitor_iface())
    duration = int(ask_number("Duration (s):", 60, 5, 3600))
    karma = ask_confirm("Enable KARMA responses to harvested SSIDs?", False)
    from netrecon.modules.probe_harvester import ProbeHarvester
    harvester = ProbeHarvester(iface, karma=karma)
    harvester.start()
    try:
        import time
        for _ in range(duration):
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        harvester.stop()
    table = make_table("Probe History", [("MAC", "key"), ("Vendor", "muted"), ("Known SSIDs", "value")])
    for dev in harvester.history()[:30]:
        table.add_row(dev["MAC"], dev["vendor"], ", ".join(dev["probed_ssids"][:8]))
    console.print(table)
    print_success("Saved probe history.")
    pause()


def _uncloak():
    print_section("Hidden SSID Uncloaker")
    bssid = ask_text("Hidden AP BSSID:")
    iface = ask_text("Monitor interface:", session.get_monitor_iface())
    timeout = int(ask_number("Timeout (s):", 120, 10, 1800))
    from netrecon.modules.probe_harvester import HiddenSSIDUncloaker
    uncloaker = HiddenSSIDUncloaker(iface, bssid, lambda e: print_success(f"Hidden AP ({e['bssid']}) -> SSID: {e['ssid']}"))
    uncloaker.start()
    try:
        import time
        deadline = time.time() + timeout
        while time.time() < deadline and not uncloaker.result():
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        uncloaker.stop()
    if not uncloaker.result():
        print_warning("SSID not observed.")
    pause()


def _beacon_audit():
    print_section("Beacon Security Audit")
    iface = ask_text("Monitor interface:", session.get_monitor_iface())
    duration = int(ask_number("Duration (s):", 30, 5, 300))
    from netrecon.modules.beacon_auditor import BeaconAuditor
    auditor = BeaconAuditor(iface)
    auditor.start()
    try:
        import time
        time.sleep(duration)
    except KeyboardInterrupt:
        pass
    finally:
        auditor.stop()
    table = make_table("Beacon Audit", [("Score", "accent"), ("SSID", "key"), ("BSSID", "value"), ("Enc", "warning"), ("Findings", "muted")])
    for a in auditor.audits():
        table.add_row(str(a.score), a.ssid, a.bssid, a.encryption, "; ".join(f.message for f in a.findings[:2]) or "No major issues")
    console.print(table)
    pause()


def _dragonblood():
    print_section("WPA3 Dragonblood Research")
    if not ask_confirm("Research-only checks require explicit authorization. Continue?", False):
        return
    bssid = ask_text("Target BSSID:")
    iface = ask_text("Monitor interface:", session.get_monitor_iface())
    from netrecon.modules.dragonblood import DragonbloodTester
    try:
        tester = DragonbloodTester(iface, bssid, research_only=True)
        for cve, desc in tester.side_channel_info().items():
            print_info(f"{cve}: {desc}")
        print_warning(tester.downgrade_note().details)
        if ask_confirm("Run dragondrain wrapper if installed?", False):
            result = tester.dragondrain_dos(lambda l: console.print(f"[dim]{l}[/dim]"))
            print_info(f"{result.test}: {result.status} - {result.details}")
    except Exception as exc:
        print_error(str(exc))
    pause()


def _mgmt_inject():
    print_section("Management Frame Injection")
    if not ask_confirm("Management frame injection disrupts WiFi clients. Continue?", False):
        return
    bssid = ask_text("AP BSSID:")
    iface = ask_text("Monitor interface:", session.get_monitor_iface())
    mode = inquirer.select(
        message="Frame mode:",
        choices=["disassoc", "action", "auth-flood", "beacon-flood"],
        pointer="❯",
    ).execute()
    target = ask_text("Target MAC:", "ff:ff:ff:ff:ff:ff")
    count = int(ask_number("Frame count:", 50, 1, 100000))
    from netrecon.modules.mgmt_injector import ManagementFrameInjector
    inj = ManagementFrameInjector(iface)
    try:
        if mode == "disassoc":
            sent = inj.disassoc_flood(bssid, target, count)
        elif mode == "action":
            sent = inj.action_frame(bssid, target, count=count)
        elif mode == "auth-flood":
            sent = inj.auth_flood(bssid, count)
        else:
            proc = inj.beacon_flood_mdk4()
            print_info(f"mdk4 started with PID {proc.pid}.")
            pause(); return
        print_success(f"Sent {sent} frame(s).")
    except Exception as exc:
        print_error(str(exc))
    pause()
