"""
NetRecon — Network Interface Utilities
Enumerate interfaces, detect monitor mode, get IP/MAC/gateway info.
"""

import subprocess
import re
import psutil
from pathlib import Path
from netrecon.utils.console import console, print_error, make_table


def get_interfaces() -> list[dict]:
    """Get all network interfaces with their details.

    Returns:
        List of dicts with keys: name, mac, ip, status, mode
    """
    interfaces = []
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()

    for iface_name, addr_list in addrs.items():
        info = {
            "name": iface_name,
            "mac": "N/A",
            "ip": "N/A",
            "status": "down",
            "mode": "managed",
        }

        # Get status
        if iface_name in stats:
            info["status"] = "up" if stats[iface_name].isup else "down"

        # Get addresses
        for addr in addr_list:
            if addr.family.name == "AF_INET":
                info["ip"] = addr.address
            elif addr.family.name == "AF_PACKET":
                info["mac"] = addr.address

        # Detect monitor mode
        if "mon" in iface_name.lower():
            info["mode"] = "monitor"
        else:
            try:
                result = subprocess.run(
                    ["iwconfig", iface_name],
                    capture_output=True, text=True, timeout=5
                )
                if "Mode:Monitor" in result.stdout:
                    info["mode"] = "monitor"
                elif "Mode:Managed" in result.stdout:
                    info["mode"] = "managed"
            except (subprocess.TimeoutExpired, FileNotFoundError):
                pass

        interfaces.append(info)

    return interfaces


def get_wireless_interfaces() -> list[str]:
    """Get names of wireless interfaces only."""
    wireless = []
    try:
        result = subprocess.run(
            ["iw", "dev"],
            capture_output=True, text=True, timeout=5
        )
        for line in result.stdout.split("\n"):
            line = line.strip()
            if line.startswith("Interface"):
                wireless.append(line.split()[-1])
    except (subprocess.TimeoutExpired, FileNotFoundError):
        # Fallback: check /sys
        import os
        wireless_path = "/sys/class/net"
        if os.path.exists(wireless_path):
            for iface in os.listdir(wireless_path):
                if os.path.exists(os.path.join(wireless_path, iface, "wireless")):
                    wireless.append(iface)
    return wireless


def get_wireless_capabilities(iface: str) -> dict:
    """Return a conservative capability view for a wireless interface."""
    capabilities = {
        "interface": iface,
        "bands": [],
        "channels_24ghz": [],
        "channels_5ghz": [],
        "supports_monitor": False,
        "driver": "unknown",
        "driver_source": "unavailable",
    }

    try:
        result = subprocess.run(
            ["iw", "phy"],
            capture_output=True, text=True, timeout=8,
        )
        current_block: list[str] = []
        found_iface = False
        for raw_line in result.stdout.splitlines():
            line = raw_line.rstrip()
            stripped = line.strip()
            if stripped.startswith("Wiphy "):
                current_block = []
                found_iface = False
            current_block.append(stripped)
            if stripped.startswith("Interface ") and stripped.split()[-1] == iface:
                found_iface = True
            if found_iface and stripped.startswith("* "):
                channel_match = re.search(r"\* (\d+) MHz \[(\d+)\]", stripped)
                if channel_match:
                    channel = int(channel_match.group(2))
                    if 1 <= channel <= 14:
                        capabilities["channels_24ghz"].append(channel)
                    else:
                        capabilities["channels_5ghz"].append(channel)
            if found_iface and stripped == "* monitor":
                capabilities["supports_monitor"] = True
        if capabilities["channels_24ghz"]:
            capabilities["bands"].append("2.4ghz")
        if capabilities["channels_5ghz"]:
            capabilities["bands"].append("5ghz")
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass

    driver_link = Path("/sys/class/net") / iface / "device" / "driver"
    try:
        resolved = driver_link.resolve(strict=True)
        capabilities["driver"] = resolved.name
        capabilities["driver_source"] = str(resolved)
    except FileNotFoundError:
        pass

    capabilities["channels_24ghz"] = sorted(set(capabilities["channels_24ghz"]))
    capabilities["channels_5ghz"] = sorted(set(capabilities["channels_5ghz"]))
    return capabilities


def get_default_gateway() -> str | None:
    """Get the default gateway IP address."""
    try:
        result = subprocess.run(
            ["ip", "route", "show", "default"],
            capture_output=True, text=True, timeout=5
        )
        match = re.search(r"default via (\S+)", result.stdout)
        if match:
            return match.group(1)
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass
    return None


def get_interface_network(iface: str) -> str | None:
    """Get the network CIDR for an interface (e.g., 192.168.1.0/24)."""
    try:
        result = subprocess.run(
            ["ip", "-o", "-4", "addr", "show", iface],
            capture_output=True, text=True, timeout=5
        )
        match = re.search(r"inet (\d+\.\d+\.\d+\.\d+/\d+)", result.stdout)
        if match:
            cidr = match.group(1)
            # Convert to network address
            ip_parts = cidr.split("/")
            ip = ip_parts[0]
            prefix = int(ip_parts[1])
            octets = ip.split(".")
            # Simple network calculation for /24, /16, etc.
            if prefix >= 24:
                return f"{octets[0]}.{octets[1]}.{octets[2]}.0/{prefix}"
            elif prefix >= 16:
                return f"{octets[0]}.{octets[1]}.0.0/{prefix}"
            else:
                return f"{octets[0]}.0.0.0/{prefix}"
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass
    return None


def display_interfaces():
    """Display all interfaces in a Rich table."""
    interfaces = get_interfaces()
    table = make_table("Network Interfaces", [
        ("Interface", "key"),
        ("MAC Address", "value"),
        ("IP Address", "value"),
        ("Status", "value"),
        ("Mode", "accent"),
    ])

    for iface in interfaces:
        status_style = "[success]UP[/success]" if iface["status"] == "up" else "[error]DOWN[/error]"
        mode_style = "[highlight]MONITOR[/highlight]" if iface["mode"] == "monitor" else "[muted]managed[/muted]"
        table.add_row(
            iface["name"],
            iface["mac"],
            iface["ip"],
            status_style,
            mode_style,
        )

    console.print(table)


def display_wireless_capabilities(iface: str):
    data = get_wireless_capabilities(iface)
    table = make_table(f"Wireless Capability Audit: {iface}", [
        ("Field", "key"),
        ("Value", "value"),
    ])
    table.add_row("Bands", ", ".join(data["bands"]) or "unknown")
    table.add_row("2.4 GHz Channels", ", ".join(map(str, data["channels_24ghz"])) or "none")
    table.add_row("5 GHz Channels", ", ".join(map(str, data["channels_5ghz"])) or "none")
    table.add_row("Monitor Mode", "yes" if data["supports_monitor"] else "no")
    table.add_row("Driver", data["driver"])
    console.print(table)
