"""
NetRecon — MAC Address Changer
Randomize or set MAC address on a network interface.
"""

import subprocess
import random
from netrecon.utils.console import console, print_success, print_error, print_info


def generate_random_mac() -> str:
    """Generate a random MAC address with a valid vendor prefix."""
    # Common vendor prefixes to look realistic
    vendors = [
        "00:1A:2B",  # Ayecom Technology
        "00:1B:44",  # SanDisk
        "00:0C:29",  # VMware
        "00:50:56",  # VMware
        "08:00:27",  # VirtualBox
        "00:16:3E",  # Xen
        "AC:DE:48",  # Private
    ]
    prefix = random.choice(vendors)
    suffix = ":".join(f"{random.randint(0, 255):02x}" for _ in range(3))
    return f"{prefix}:{suffix}"


def get_current_mac(interface: str) -> str | None:
    """Get the current MAC address of an interface."""
    try:
        result = subprocess.run(
            ["ip", "link", "show", interface],
            capture_output=True, text=True, timeout=5
        )
        for line in result.stdout.split("\n"):
            if "link/ether" in line:
                return line.strip().split()[1]
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass
    return None


def change_mac(interface: str, new_mac: str | None = None) -> bool:
    """Change the MAC address of an interface.

    Args:
        interface: Network interface name
        new_mac: Specific MAC to set, or None for random

    Returns:
        True if successful
    """
    if new_mac is None:
        new_mac = generate_random_mac()

    old_mac = get_current_mac(interface)
    print_info(f"Current MAC: {old_mac}")
    print_info(f"New MAC:     {new_mac}")

    try:
        # Bring interface down
        subprocess.run(
            ["ip", "link", "set", interface, "down"],
            capture_output=True, text=True, timeout=5, check=True
        )

        # Set new MAC
        subprocess.run(
            ["ip", "link", "set", interface, "address", new_mac],
            capture_output=True, text=True, timeout=5, check=True
        )

        # Bring interface back up
        subprocess.run(
            ["ip", "link", "set", interface, "up"],
            capture_output=True, text=True, timeout=5, check=True
        )

        # Verify
        current = get_current_mac(interface)
        if current and current.lower() == new_mac.lower():
            print_success(f"MAC changed successfully: {old_mac} → {new_mac}")
            return True
        else:
            print_error("MAC change verification failed.")
            return False

    except subprocess.CalledProcessError as e:
        print_error(f"Failed to change MAC: {e.stderr}")
        return False


def restore_mac(interface: str) -> bool:
    """Restore the original (permanent) MAC address.

    Uses 'ethtool -P' or reads from /sys to get the permanent address.
    """
    try:
        # Try to get permanent MAC from sysfs
        import os
        perm_path = f"/sys/class/net/{interface}/address"
        # Actually, /sys/class/net/X/address shows current, not permanent
        # Use ethtool instead
        result = subprocess.run(
            ["ethtool", "-P", interface],
            capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0 and "Permanent address:" in result.stdout:
            perm_mac = result.stdout.strip().split(":")[-6:]
            perm_mac = ":".join(result.stdout.strip().split()[-1].split(":"))
            return change_mac(interface, perm_mac)
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass

    print_error("Could not determine permanent MAC address.")
    return False
