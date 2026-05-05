"""Stress test submenu — deauth, beacon, ARP, DHCP, L3/L4 and WiFi management stress."""
from InquirerPy import inquirer
from InquirerPy.separator import Separator
from netrecon.utils.console import console, print_section, print_error, print_info
from netrecon.menus.helpers import pause, ask_text, ask_number, ask_confirm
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
                {"name": "🌊  ARP Flood / Storm", "value": "arp"},
                {"name": "🧾  DHCP Starvation", "value": "dhcp"},
                Separator("── Layer 3/4 ──"),
                {"name": "🌐  TCP SYN Flood", "value": "syn"},
                {"name": "📦  UDP Flood", "value": "udp"},
                {"name": "📍  ICMP Flood", "value": "icmp"},
                {"name": "🧩  Fragmentation Stress", "value": "fragment"},
                Separator("── WiFi Management ──"),
                {"name": "🔐  WiFi Auth Flood", "value": "auth"},
                {"name": "🔗  WiFi Assoc Flood", "value": "assoc"},
                {"name": "📻  CTS-to-Self Simulation", "value": "cts"},
                Separator("── Rate-Limited Legit Tests ──"),
                {"name": "📈  Bandwidth Test", "value": "bandwidth"},
                {"name": "⏱   Latency Test", "value": "latency"},
                {"name": "🔌  Concurrent Connections", "value": "concurrent"},
                Separator(),
                {"name": "⬅  Back", "value": "back"},
            ],
        ).execute()
        if c == "back":
            return
        {
            "deauth": _deauth, "beacon": _beacon, "arp": _arp, "dhcp": _dhcp,
            "syn": _syn, "udp": _udp, "icmp": _icmp, "fragment": _fragment,
            "auth": _auth, "assoc": _assoc, "cts": _cts,
            "bandwidth": _bandwidth, "latency": _latency, "concurrent": _concurrent,
        }[c]()


def _deauth():
    print_section("Deauth Flood")
    ch = int(ask_number("Channel:", 6, 1, 165))
    bssid = ask_text("AP BSSID:", "ff:ff:ff:ff:ff:ff")
    client = ask_text("Target client MAC:", "ff:ff:ff:ff:ff:ff")
    iface = ask_text("Monitor interface:", session.get_monitor_iface())
    dur = int(ask_number("Duration (s):", 30, 5, 300))
    reason = int(ask_number("Reason code:", 7, 1, 45))
    rate = int(ask_number("Rate pps:", 100, 1, 10000))
    hop = ask_confirm("Channel hop 1-13?", False)
    from netrecon.core.stress_engine import deauth_flood
    deauth_flood(iface, ch, dur, bssid=bssid, target_client=client, reason_code=reason, rate=rate, channel_hop=hop)
    pause()


def _beacon():
    print_section("Beacon Flood")
    ch = int(ask_number("Channel:", 6, 1, 165))
    iface = ask_text("Monitor interface:", session.get_monitor_iface())
    count = int(ask_number("Fake SSIDs:", 50, 1, 500))
    dur = int(ask_number("Duration (s):", 30, 5))
    custom = ask_text("Custom SSIDs (comma-sep, blank=random):", "")
    ssid_file = ask_text("SSID file (blank=none):", "")
    encryption = ask_text("Encryption type (wpa2/wep/open):", "wpa2")
    rate = int(ask_number("Rate pps:", 100, 1, 10000))
    ssids = [s.strip() for s in custom.split(",") if s.strip()] if custom else None
    from netrecon.core.stress_engine import beacon_flood
    beacon_flood(iface, ssids, ch, count, dur, ssid_file=ssid_file or None, encryption=encryption, rate=rate)
    pause()


def _arp():
    print_section("ARP Flood / Storm")
    subnet_mode = ask_confirm("Use subnet-wide ARP storm?", False)
    iface = ask_text("Interface:", "wlan0")
    dur = int(ask_number("Duration (s):", 30, 5))
    rate = int(ask_number("Rate pps:", 1000, 1, 10000))
    from netrecon.core.stress_engine import arp_flood, arp_storm
    if subnet_mode:
        subnet = ask_text("Subnet CIDR:", "192.168.1.0/24")
        cam = ask_confirm("Random source MACs for CAM pressure?", True)
        arp_storm(iface, subnet, dur, rate, cam)
    else:
        target = ask_text("Target IP:")
        from netrecon.utils.validators import validate_ip
        if not validate_ip(target):
            print_error(f"Invalid IP: {target}"); pause(); return
        arp_flood(iface, target, dur, rate)
    pause()


def _dhcp():
    print_section("DHCP Starvation")
    iface = ask_text("Interface:", "eth0")
    count = int(ask_number("DISCOVER count:", 500, 1, 100000))
    rate = int(ask_number("Rate pps:", 50, 1, 10000))
    rogue = ask_confirm("Start rogue DHCP server after burst?", False)
    from netrecon.core.stress_engine import dhcp_starvation
    print_info(str(dhcp_starvation(iface, count, rate, rogue)))
    pause()


def _syn():
    print_section("TCP SYN Flood")
    target = ask_text("Target IP:")
    port = int(ask_number("Target port:", 80, 1, 65535))
    dur = int(ask_number("Duration (s):", 30, 1, 3600))
    rate = int(ask_number("Rate pps:", 1000, 1, 10000))
    from netrecon.core.stress_engine import syn_flood
    syn_flood(target, port, dur, rate)
    pause()


def _udp():
    print_section("UDP Flood")
    target = ask_text("Target IP:")
    port = int(ask_number("Target port:", 53, 1, 65535))
    dur = int(ask_number("Duration (s):", 30, 1, 3600))
    rate = int(ask_number("Rate pps:", 1000, 1, 10000))
    size = int(ask_number("Payload size bytes:", 512, 1, 1400))
    from netrecon.core.stress_engine import udp_flood
    udp_flood(target, port, dur, rate, size, size)
    pause()


def _icmp():
    print_section("ICMP Flood")
    target = ask_text("Target IP:")
    dur = int(ask_number("Duration (s):", 30, 1, 3600))
    rate = int(ask_number("Rate pps:", 500, 1, 10000))
    size = int(ask_number("Payload size bytes:", 1400, 1, 4096))
    from netrecon.core.stress_engine import icmp_flood
    icmp_flood(target, dur, rate, size)
    pause()


def _fragment():
    print_section("Fragmentation Stress")
    target = ask_text("Target IP:")
    dur = int(ask_number("Duration (s):", 10, 1, 300))
    rate = int(ask_number("Rate pps:", 100, 1, 10000))
    from netrecon.core.stress_engine import fragmentation_attack
    print_info(f"Sent {fragmentation_attack(target, dur, rate)} fragments")
    pause()


def _auth():
    print_section("WiFi Auth Flood")
    bssid = ask_text("AP BSSID:")
    iface = ask_text("Monitor interface:", session.get_monitor_iface())
    dur = int(ask_number("Duration (s):", 30, 1, 3600))
    rate = int(ask_number("Rate pps:", 100, 1, 10000))
    from netrecon.core.stress_engine import wifi_auth_flood
    print_info(f"Sent {wifi_auth_flood(iface, bssid, dur, rate)} auth frames")
    pause()


def _assoc():
    print_section("WiFi Assoc Flood")
    bssid = ask_text("AP BSSID:")
    ssid = ask_text("SSID:")
    iface = ask_text("Monitor interface:", session.get_monitor_iface())
    dur = int(ask_number("Duration (s):", 30, 1, 3600))
    rate = int(ask_number("Rate pps:", 100, 1, 10000))
    from netrecon.core.stress_engine import wifi_assoc_flood
    print_info(f"Sent {wifi_assoc_flood(iface, bssid, ssid, dur, rate)} assoc frames")
    pause()


def _cts():
    print_section("CTS-to-Self Simulation")
    iface = ask_text("Monitor interface:", session.get_monitor_iface())
    dur = int(ask_number("Duration (s):", 10, 1, 300))
    rate = int(ask_number("Rate pps:", 100, 1, 10000))
    from netrecon.core.stress_engine import cts_to_self
    print_info(f"Sent {cts_to_self(iface, dur, rate)} CTS frames")
    pause()


def _bandwidth():
    print_section("Bandwidth Stress Test")
    target = ask_text("Target IP:")
    rate = ask_text("Rate:", "10Mbps")
    dur = int(ask_number("Duration (s):", 30, 1, 3600))
    from netrecon.core.stress_engine import bandwidth_test
    print_info(str(bandwidth_test(target, rate, dur)))
    pause()


def _latency():
    print_section("Latency Stress Test")
    target = ask_text("Target IP:")
    dur = int(ask_number("Duration (s):", 60, 1, 3600))
    from netrecon.core.stress_engine import latency_stress
    print_info(str(latency_stress(target, dur)))
    pause()


def _concurrent():
    print_section("Concurrent Connection Storm")
    target = ask_text("Target IP:")
    port = int(ask_number("Target port:", 80, 1, 65535))
    connections = int(ask_number("Connections:", 100, 1, 10000))
    dur = int(ask_number("Hold duration (s):", 30, 1, 3600))
    from netrecon.core.stress_engine import concurrent_connection_storm
    print_info(str(concurrent_connection_storm(target, port, connections, dur)))
    pause()
