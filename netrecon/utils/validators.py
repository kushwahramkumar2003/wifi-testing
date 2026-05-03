"""
NetRecon — Input Validators
Regex-based validation for MAC addresses, IP addresses, CIDR, file paths.
"""

import re
import os


def validate_mac(mac: str) -> bool:
    """Validate a MAC address (AA:BB:CC:DD:EE:FF format)."""
    pattern = r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$"
    return bool(re.match(pattern, mac))


def validate_ip(ip: str) -> bool:
    """Validate an IPv4 address."""
    pattern = r"^(\d{1,3}\.){3}\d{1,3}$"
    if not re.match(pattern, ip):
        return False
    return all(0 <= int(octet) <= 255 for octet in ip.split("."))


def validate_cidr(cidr: str) -> bool:
    """Validate a CIDR notation (e.g., 192.168.1.0/24)."""
    pattern = r"^(\d{1,3}\.){3}\d{1,3}/\d{1,2}$"
    if not re.match(pattern, cidr):
        return False
    ip, prefix = cidr.rsplit("/", 1)
    return validate_ip(ip) and 0 <= int(prefix) <= 32


def validate_channel(channel: int) -> bool:
    """Validate a WiFi channel number (1-14 for 2.4GHz, up to 165 for 5GHz)."""
    valid_channels = list(range(1, 15)) + [
        36, 40, 44, 48, 52, 56, 60, 64,
        100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144,
        149, 153, 157, 161, 165
    ]
    return channel in valid_channels


def validate_file_exists(path: str) -> bool:
    """Check if a file exists and is readable."""
    return os.path.isfile(path) and os.access(path, os.R_OK)


def validate_port(port: int) -> bool:
    """Validate a port number."""
    return 1 <= port <= 65535


def validate_port_range(port_range: str) -> bool:
    """Validate a port range string (e.g., '1-1000' or '80,443,8080')."""
    if "-" in port_range:
        parts = port_range.split("-")
        if len(parts) != 2:
            return False
        try:
            start, end = int(parts[0]), int(parts[1])
            return validate_port(start) and validate_port(end) and start <= end
        except ValueError:
            return False
    elif "," in port_range:
        try:
            return all(validate_port(int(p.strip())) for p in port_range.split(","))
        except ValueError:
            return False
    else:
        try:
            return validate_port(int(port_range))
        except ValueError:
            return False


def parse_port_range(port_range: str) -> list[int]:
    """Parse a port range string into a list of port numbers."""
    ports = []
    if "-" in port_range:
        start, end = port_range.split("-")
        ports = list(range(int(start), int(end) + 1))
    elif "," in port_range:
        ports = [int(p.strip()) for p in port_range.split(",")]
    else:
        ports = [int(port_range)]
    return ports
