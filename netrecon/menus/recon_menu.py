"""Recon submenu — safe host/port/WiFi scans and aggregate pipelines."""
from InquirerPy import inquirer
from InquirerPy.separator import Separator
from netrecon.utils.console import console, print_section, print_info, print_warning, print_error
from netrecon.menus.helpers import pause, ask_text, ask_number, ask_confirm


def recon_menu():
    while True:
        console.print("\n[title]━━━ 🔍 RECON ━━━[/title]")
        c = inquirer.select(
            message="Select:", pointer="❯", qmark="",
            choices=[
                {"name": "🌐  ARP Scan — discover LAN devices", "value": "arp"},
                {"name": "🔌  Port Scan — scan target ports", "value": "ports"},
                {"name": "🪪  Banner Grab — read service greetings", "value": "banner"},
                {"name": "📡  WiFi Scan — nearby SSIDs (auto-detects mode)", "value": "wifi"},
                {"name": "🧭  Topology Snapshot — route and hops", "value": "topology"},
                {"name": "🗺   Full Safe Recon Pipeline", "value": "all"},
                {"name": "ℹ️   Interface Info", "value": "info"},
                Separator(),
                {"name": "⬅  Back", "value": "back"},
            ],
        ).execute()
        if c == "back":
            return
        {
            "arp": _arp,
            "ports": _ports,
            "banner": _banner,
            "wifi": _wifi,
            "topology": _topology,
            "all": _all,
            "info": _info,
        }[c]()


def _arp():
    print_section("ARP Network Scan")
    iface = ask_text("Interface:", "wlan0")
    net = ask_text("Network CIDR (blank=auto):", "")
    timeout = int(ask_number("Timeout (s):", 3, 1, 30))
    from netrecon.utils.interface import get_interface_network
    from netrecon.core.scanner import arp_scan, display_hosts
    if not net:
        net = get_interface_network(iface)
        if not net:
            print_error(f"Cannot detect network for {iface}")
            pause(); return
        print_info(f"Auto-detected: {net}")
    hosts = arp_scan(iface, net, timeout)
    if hosts:
        display_hosts(hosts)
        if ask_confirm("Save results?"):
            from netrecon.utils.reporter import save_scan_results
            save_scan_results(hosts, "arp_scan")
    else:
        print_warning("No hosts found.")
    pause()


def _ports():
    print_section("Port Scan")
    target = ask_text("Target IP:")
    pr = ask_text("Ports (e.g. 1-1024 or 80,443):", "1-1024")
    from netrecon.utils.validators import validate_ip, validate_port_range, parse_port_range
    if not validate_ip(target):
        print_error(f"Invalid IP: {target}"); pause(); return
    if not validate_port_range(pr):
        print_error(f"Invalid range: {pr}"); pause(); return
    from netrecon.core.scanner import port_scan, display_ports
    results = port_scan(target, parse_port_range(pr))
    if results:
        display_ports(results, target)
    else:
        print_warning("No open ports.")
    pause()


def _wifi():
    print_section("WiFi Scan")
    from netrecon.core.session import session
    from netrecon.utils.interface import get_wireless_interfaces

    # Smart default: use monitor iface if active, else first wireless iface
    if session.is_monitor_active and session.monitor_interface:
        default_iface = session.monitor_interface
    else:
        wireless = get_wireless_interfaces()
        default_iface = wireless[0] if wireless else (session.original_interface or "wlan0")

    iface = ask_text("Wireless interface:", default_iface)
    dur = int(ask_number("Duration (s):", 15, 5, 120))
    from netrecon.core.wifi_manager import scan_networks, display_networks
    nets = scan_networks(iface, dur)
    if nets:
        display_networks(nets)
        if ask_confirm("Save?"):
            from netrecon.utils.reporter import save_scan_results
            save_scan_results(nets, "wifi_scan")
    else:
        print_warning("No networks found. Try: sudo ip link set <iface> up")
    pause()


def _banner():
    print_section("Banner Grab")
    target = ask_text("Target IP:")
    pr = ask_text("Ports (e.g. 21,22,80,443,8080):", "21,22,80,443,8080")
    timeout = float(ask_number("Timeout per port (s):", 3, 1, 15))
    from netrecon.utils.validators import validate_ip, validate_port_range, parse_port_range
    if not validate_ip(target):
        print_error(f"Invalid IP: {target}"); pause(); return
    if not validate_port_range(pr):
        print_error(f"Invalid range: {pr}"); pause(); return
    from netrecon.core.scanner import banner_grab, display_banners
    results = banner_grab(target, parse_port_range(pr), timeout)
    if results:
        display_banners(results, target)
    else:
        print_warning("No banners collected.")
    pause()


def _topology():
    print_section("Topology Snapshot")
    target = ask_text("Optional target IP (blank=local route only):", "")
    from netrecon.core.scanner import topology_snapshot, display_topology
    result = topology_snapshot(target or None)
    display_topology(result)
    pause()


def _all():
    print_section("Full Safe Recon Pipeline")
    iface = ask_text("Primary interface:", "wlan0")
    net = ask_text("Network CIDR (blank=auto):", "")
    target = ask_text("Target IP for deeper scans (blank=first discovered host):", "")
    pr = ask_text("Ports for deeper scans:", "21,22,80,443,8080")
    wifi_iface = ask_text("WiFi interface for environment scan (blank=skip):", "")
    wifi_dur = int(ask_number("WiFi scan duration (s):", 15, 5, 120))
    profile = inquirer.select(
        message="Nmap profile:",
        choices=["quick", "full", "stealth", "aggressive", "vuln"],
        pointer="❯",
    ).execute()
    from netrecon.commands.scan import scan_all
    scan_all(
        interface=iface,
        network=net or None,
        target=target or None,
        port_range=pr,
        wifi_interface=wifi_iface or None,
        wifi_duration=wifi_dur,
        nmap_profile=profile,
    )
    pause()


def _info():
    print_section("Interface Info")
    from netrecon.utils.interface import display_interfaces, get_default_gateway
    display_interfaces()
    gw = get_default_gateway()
    if gw:
        print_info(f"Gateway: {gw}")
    pause()
