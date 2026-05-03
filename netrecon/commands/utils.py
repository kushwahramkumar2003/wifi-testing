"""
NetRecon — Utility Commands
Interface listing, MAC changer, tool dependency check, report export.
"""

import typer
import shutil
from typing import Optional
from typing_extensions import Annotated
from netrecon.utils.console import (
    console, print_section, print_info, print_success, print_error, print_warning, make_table
)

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

    tools = {
        "aircrack-ng": "WPA cracking",
        "airmon-ng": "Monitor mode control",
        "airodump-ng": "WiFi scanning & capture",
        "aireplay-ng": "Packet injection & deauth",
        "hashcat": "Hash cracking (GPU-accelerated)",
        "iw": "Wireless interface management",
        "iwconfig": "Wireless config (legacy)",
        "ip": "Network interface management",
        "ethtool": "NIC diagnostics",
        "python3": "Python runtime",
    }

    optional_tools = {
        "john": "John the Ripper (password cracking)",
        "nmap": "Network mapper (advanced scanning)",
        "macchanger": "MAC address spoofing",
        "tshark": "CLI packet capture (Wireshark)",
        "hcxdumptool": "PMKID capture",
        "hcxpcapngtool": "Convert captures to hashcat format",
        "netcat": "Network utility",
        "nc": "Netcat (alternative name)",
        "curl": "URL transfer tool",
    }

    table = make_table("Required Tools", [
        ("Tool", "key"),
        ("Status", "value"),
        ("Purpose", "muted"),
    ])

    all_found = True
    for tool, purpose in tools.items():
        path = shutil.which(tool)
        if path:
            table.add_row(tool, "[success]✔ Installed[/success]", purpose)
        else:
            table.add_row(tool, "[error]✘ Missing[/error]", purpose)
            all_found = False

    console.print(table)

    # Optional tools
    table2 = make_table("Optional Tools", [
        ("Tool", "key"),
        ("Status", "value"),
        ("Purpose", "muted"),
    ])

    for tool, purpose in optional_tools.items():
        path = shutil.which(tool)
        if path:
            table2.add_row(tool, "[success]✔ Installed[/success]", purpose)
        else:
            table2.add_row(tool, "[warning]○ Not found[/warning]", purpose)

    console.print(table2)

    # Python packages
    print_section("Python Packages")
    packages = {
        "scapy": "Packet crafting & injection",
        "typer": "CLI framework",
        "rich": "Terminal UI & formatting",
        "psutil": "System & process utilities",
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

    if all_found:
        print_success("All required dependencies are installed!")
    else:
        print_warning("Some dependencies are missing. Install with:")
        console.print("[muted]  pip install -r requirements.txt[/muted]")
        console.print("[muted]  sudo pacman -S aircrack-ng hashcat[/muted]")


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
