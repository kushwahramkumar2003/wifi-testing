"""
NetRecon — Utility Commands
Interface listing, MAC changer, tool dependency check, report export.
"""

import typer
import shutil
import subprocess
from typing import Optional
from typing_extensions import Annotated
from netrecon.utils.console import (
    console, print_section, print_info, print_success, print_error, print_warning, make_table
)
from netrecon.config_manager import config_manager
from netrecon.registry import registry
from netrecon.utils.interface import display_wireless_capabilities

app = typer.Typer(
    name="utils",
    help="🛠  Utilities — interfaces, MAC changer, tool check, reports",
    no_args_is_help=True,
)


@app.command()
def interfaces():
    """List all network interfaces with status and mode."""
    print_section("Network Interfaces")

    from netrecon.utils.interface import display_interfaces, get_default_gateway, get_wireless_interfaces

    display_interfaces()

    gateway = get_default_gateway()
    if gateway:
        print_info(f"Default Gateway: {gateway}")

    wireless = get_wireless_interfaces()
    if wireless:
        print_info(f"Wireless Interfaces: {', '.join(wireless)}")
    else:
        print_warning("No wireless interfaces detected.")


@app.command()
def mac(
    interface: Annotated[str, typer.Option("-i", "--interface", help="Network interface")] = "wlan0",
    random: Annotated[bool, typer.Option("--random", help="Set a random MAC address")] = False,
    set_mac: Annotated[Optional[str], typer.Option("--set", help="Set specific MAC address")] = None,
    restore: Annotated[bool, typer.Option("--restore", help="Restore original MAC")] = False,
    show: Annotated[bool, typer.Option("--show", help="Show current MAC only")] = False,
):
    """Change or view MAC address on a network interface."""
    from netrecon.utils.root_check import require_root
    from netrecon.utils.mac_changer import change_mac, get_current_mac, restore_mac

    print_section("MAC Address Manager")

    if show:
        current = get_current_mac(interface)
        print_info(f"Interface: {interface}")
        print_info(f"MAC:       {current or 'N/A'}")
        return

    require_root()

    if restore:
        restore_mac(interface)
    elif set_mac:
        from netrecon.utils.validators import validate_mac
        if not validate_mac(set_mac):
            print_error(f"Invalid MAC address: {set_mac}")
            raise typer.Exit(1)
        change_mac(interface, set_mac)
    elif random:
        change_mac(interface)
    else:
        # Default: show current MAC
        current = get_current_mac(interface)
        print_info(f"Interface: {interface}")
        print_info(f"MAC:       {current or 'N/A'}")
        console.print("[muted]  Use --random, --set, or --restore to change.[/muted]")


@app.command()
def check():
    """Verify all required security tools are installed."""
    print_section("Dependency Check")
    config_manager.load()
    registry.discover()

    tools = {
        "aircrack-ng": ("WPA cracking", True),
        "airmon-ng": ("Monitor mode control", True),
        "airodump-ng": ("WiFi scanning & capture", True),
        "aireplay-ng": ("Packet injection & deauth", True),
        "hashcat": ("Hash cracking", True),
        "iw": ("Wireless interface management", True),
        "iwconfig": ("Wireless config", True),
        "ip": ("Network interface management", True),
        "ethtool": ("NIC diagnostics", True),
        "python3": ("Python runtime", True),
        "hcxdumptool": ("PMKID capture", False),
        "hcxpcapngtool": ("Hash conversion", False),
        "hostapd": ("AP services", False),
        "dnsmasq": ("DHCP/DNS services", False),
        "mitmproxy": ("HTTP debugging proxy", False),
        "iptables": ("Packet filtering", False),
        "nmap": ("Advanced network mapper", False),
        "masscan": ("High-speed port scan", False),
        "mdk4": ("802.11 stress testing", False),
        "netdiscover": ("ARP discovery", False),
        "tcpdump": ("Packet capture", False),
        "ettercap": ("Legacy MITM tooling", False),
        "bettercap": ("MITM framework", False),
        "john": ("Password cracking", False),
        "tshark": ("Packet inspection", False),
        "curl": ("Downloads", False),
    }

    install_hints = {
        "apt": "sudo apt install aircrack-ng hashcat iw net-tools hcxtools hostapd dnsmasq mitmproxy nmap masscan tcpdump ettercap-text-only bettercap",
        "pacman": "sudo pacman -S aircrack-ng hashcat iw wireless_tools hcxtools hostapd dnsmasq mitmproxy nmap masscan tcpdump ettercap bettercap",
        "yum": "sudo yum install aircrack-ng hashcat iw wireless-tools hcxtools hostapd dnsmasq mitmproxy nmap masscan tcpdump ettercap bettercap",
    }

    table = make_table("Required Tools", [
        ("Tool", "key"),
        ("Status", "value"),
        ("Version", "muted"),
        ("Purpose", "muted"),
    ])

    all_found = True
    missing_required = []
    missing_optional = []
    for tool, (purpose, required) in tools.items():
        path = shutil.which(tool)
        version = "n/a"
        if path:
            try:
                result = subprocess.run([tool, "--version"], capture_output=True, text=True, timeout=3)
                first_line = (result.stdout or result.stderr).splitlines()[0].strip()
                version = first_line[:48] if first_line else "detected"
            except Exception:
                version = "detected"

        status_text = "[success]✔ Installed[/success]" if path else ("[error]✘ Missing[/error]" if required else "[warning]○ Not found[/warning]")
        if path:
            table.add_row(tool, status_text, version, purpose)
        else:
            table.add_row(tool, status_text, "-", purpose)
            if required:
                missing_required.append(tool)
                all_found = False
            else:
                missing_optional.append(tool)

    console.print(table)

    # Python packages
    print_section("Python Packages")
    packages = {
        "scapy": "Packet crafting & injection",
        "typer": "CLI framework",
        "rich": "Terminal UI & formatting",
        "psutil": "System & process utilities",
        "jinja2": "Report templates",
        "textual": "Future TUI app shell",
    }

    table3 = make_table("Python Dependencies", [
        ("Package", "key"),
        ("Status", "value"),
        ("Purpose", "muted"),
    ])

    for pkg, purpose in packages.items():
        try:
            __import__(pkg)
            table3.add_row(pkg, "[success]✔ Installed[/success]", purpose)
        except ImportError:
            table3.add_row(pkg, "[error]✘ Missing[/error]", purpose)
            all_found = False

    console.print(table3)

    print_section("Registry")
    table4 = make_table("Safe Modules", [("Name", "key"), ("Dependencies", "muted")])
    for module in registry.list_modules():
        deps = [f"{name}:{'ok' if ok else 'missing'}" for name, ok in module.dependency_status().items()]
        table4.add_row(module.name, ", ".join(deps) or "none")
    console.print(table4)

    print_section("Adapter Audit")
    try:
        display_wireless_capabilities(config_manager.get().get("interface", "wlan0"))
    except Exception as exc:
        print_warning(f"Capability audit skipped: {exc}")

    if all_found:
        print_success("All required dependencies are installed!")
    else:
        print_warning(f"Missing required tools: {', '.join(missing_required)}")
        if missing_optional:
            print_info(f"Missing optional tools: {', '.join(missing_optional)}")
        print_warning("Install suggestions:")
        for distro, command in install_hints.items():
            console.print(f"[muted]{distro}: {command}[/muted]")
        console.print("[muted]  pip install -r requirements.txt[/muted]")


@app.command()
def report(
    fmt: Annotated[str, typer.Option("-f", "--format", help="Report format: json or txt")] = "json",
    output_dir: Annotated[str, typer.Option("-o", "--output", help="Output directory")] = "./output",
):
    """List or manage saved reports in the output directory."""
    import os

    print_section("Saved Reports")

    if not os.path.exists(output_dir):
        print_warning(f"No output directory found: {output_dir}")
        return

    files = sorted(os.listdir(output_dir))
    reports = [f for f in files if f.endswith((".json", ".txt", ".cap"))]

    if not reports:
        print_warning("No reports found. Run scans with --save flag.")
        return

    table = make_table("Reports", [
        ("#", "muted"),
        ("File", "key"),
        ("Type", "value"),
        ("Size", "muted"),
    ])

    for i, filename in enumerate(reports, 1):
        filepath = os.path.join(output_dir, filename)
        size = os.path.getsize(filepath)
        ext = filename.rsplit(".", 1)[-1].upper()

        size_str = f"{size:,} B"
        if size > 1024:
            size_str = f"{size/1024:.1f} KB"
        if size > 1024 * 1024:
            size_str = f"{size/1024/1024:.1f} MB"

        table.add_row(str(i), filename, ext, size_str)

    console.print(table)


@app.command("update-oui")
def update_oui(
    url: Annotated[Optional[str], typer.Option("--url",
        help="Custom OUI CSV URL (default: IEEE standards-oui.ieee.org)"
    )] = None,
    timeout: Annotated[int, typer.Option("--timeout",
        help="Download timeout in seconds"
    )] = 30,
):
    """🔄 Download & refresh the IEEE OUI vendor database.

    Downloads the official OUI CSV from IEEE, parses all vendor entries,
    and updates netrecon/data/oui_vendors.json.  Run this periodically
    to get new vendor prefixes.

    \b
    EXAMPLE
      netrecon --cli utils update-oui
      netrecon --cli utils update-oui --url https://my-mirror.local/oui.csv
    """
    import csv
    import io
    import json
    import urllib.request
    from pathlib import Path
    from collections import defaultdict

    OUI_URL  = url or "https://standards-oui.ieee.org/oui/oui.csv"
    OUI_PATH = Path(__file__).parent.parent / "data" / "oui_vendors.json"

    print_section("OUI Vendor Database Update")
    print_info(f"Downloading from: {OUI_URL}")

    try:
        with console.status("[bright_cyan]Downloading OUI database…[/bright_cyan]"):
            req = urllib.request.Request(
                OUI_URL,
                headers={"User-Agent": "NetRecon/2.0 OUI-Updater"},
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")

    except Exception as exc:
        print_error(f"Download failed: {exc}")
        raise typer.Exit(1)

    print_info(f"Downloaded {len(raw):,} bytes — parsing…")

    # Parse CSV: Registry,Assignment,Organization Name,Organization Address
    vendor_map: dict[str, list[str]] = defaultdict(list)
    try:
        reader = csv.DictReader(io.StringIO(raw))
        for row in reader:
            oui   = row.get("Assignment", "").strip()   # e.g. "A4C3F0"
            name  = row.get("Organization Name", "").strip()
            if not oui or not name or len(oui) != 6:
                continue
            # Format as "A4:C3:F0"
            prefix = ":".join(oui[i:i+2].upper() for i in (0, 2, 4))
            vendor_map[name].append(prefix)
    except Exception as exc:
        print_error(f"CSV parse error: {exc}")
        raise typer.Exit(1)

    n_vendors = len(vendor_map)
    n_prefixes = sum(len(v) for v in vendor_map.values())
    print_info(f"Parsed {n_vendors:,} vendors with {n_prefixes:,} OUI prefixes.")

    # Load existing DB to preserve manual additions
    existing: dict = {}
    if OUI_PATH.exists():
        try:
            existing = json.loads(OUI_PATH.read_text()).get("vendors", {})
        except Exception:
            pass

    # Merge: new overrides old for same vendor name
    merged = {**existing, **{k: list(set(v)) for k, v in vendor_map.items()}}

    OUI_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUI_PATH.write_text(json.dumps(
        {"vendors": merged, "_updated": __import__("time").strftime("%Y-%m-%d")},
        indent=2,
    ))
    print_success(
        f"Saved {len(merged):,} vendors → {OUI_PATH}\n"
        f"  Run `netrecon --cli spoof mac --list-vendors` to browse."
    )
