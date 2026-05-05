"""
NetRecon — MAC Spoofer Module
Full identity-manipulation engine: random, vendor-specific, cloned,
cycling, and persistent MAC address control with auto-restore.

⚠️  Educational use only. Only use on interfaces/networks you own or
    have explicit written permission to test.
"""

from __future__ import annotations

import atexit
import json
import os
import random
import re
import signal
import subprocess
import threading
import time
from pathlib import Path
from typing import Optional

# ── OUI database path ─────────────────────────────────────────────────────────
_OUI_DB_PATH = Path(__file__).parent.parent / "data" / "oui_vendors.json"

# Cached vendor map: "Apple" → ["A4:C3:F0", ...]
_VENDOR_MAP: dict[str, list[str]] = {}

# Reverse map: "A4:C3:F0" → "Apple"
_OUI_REVERSE: dict[str, str] = {}

# ── MAC format regex ──────────────────────────────────────────────────────────
_MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")

# ── Registry of original MACs (preserved across calls) ────────────────────────
_ORIGINAL_MACS: dict[str, str] = {}   # { interface → original_mac }
_RESTORE_LOCK = threading.Lock()


# ─────────────────────────────────────────────────────────────────────────────
# OUI database helpers
# ─────────────────────────────────────────────────────────────────────────────

def _load_oui_db() -> None:
    """Load OUI vendor database from JSON once."""
    global _VENDOR_MAP, _OUI_REVERSE
    if _VENDOR_MAP:
        return
    try:
        data = json.loads(_OUI_DB_PATH.read_text())
        _VENDOR_MAP = data.get("vendors", {})
        for vendor, prefixes in _VENDOR_MAP.items():
            for prefix in prefixes:
                _OUI_REVERSE[prefix.upper()] = vendor
    except Exception:
        _VENDOR_MAP = {}
        _OUI_REVERSE = {}


def get_vendor_list() -> list[str]:
    """Return sorted list of all vendor names in the database."""
    _load_oui_db()
    return sorted(_VENDOR_MAP.keys())


def lookup_vendor(mac: str) -> str:
    """Reverse-lookup vendor name from a MAC address.

    Args:
        mac: Full MAC address, e.g. ``"A4:C3:F0:1A:2B:3C"``

    Returns:
        Vendor name, or ``"Unknown"`` if not found.

    Example::

        >>> lookup_vendor("A4:C3:F0:1A:2B:3C")
        'Apple'
    """
    _load_oui_db()
    oui = mac.upper()[:8]  # "A4:C3:F0"
    return _OUI_REVERSE.get(oui, "Unknown")


def get_vendor_prefix(vendor: str) -> Optional[str]:
    """Return a random OUI prefix for the given vendor name.

    Args:
        vendor: Vendor name (case-insensitive prefix match supported).

    Returns:
        An OUI string like ``"A4:C3:F0"``, or ``None`` if not found.

    Example::

        >>> get_vendor_prefix("Apple")
        'A4:C3:F0'
    """
    _load_oui_db()
    # Exact match first
    if vendor in _VENDOR_MAP:
        return random.choice(_VENDOR_MAP[vendor])
    # Case-insensitive substring match
    lower = vendor.lower()
    for name, prefixes in _VENDOR_MAP.items():
        if lower in name.lower():
            return random.choice(prefixes)
    return None


# ─────────────────────────────────────────────────────────────────────────────
# Core MAC utilities
# ─────────────────────────────────────────────────────────────────────────────

def validate_mac(mac: str) -> bool:
    """Validate MAC address format.

    Ensures the string is ``XX:XX:XX:XX:XX:XX`` where X is a hex digit.

    Args:
        mac: MAC address string to validate.

    Returns:
        ``True`` if valid, ``False`` otherwise.

    Example::

        >>> validate_mac("A4:C3:F0:1A:2B:3C")
        True
        >>> validate_mac("gg:zz:invalid")
        False
    """
    return bool(_MAC_RE.match(mac))


def _make_unicast_locally_administered(first_byte_hex: str) -> str:
    """Ensure a MAC octet is unicast (bit0=0) and locally-administered (bit1=1).

    The second-least-significant bit (LA bit) set to 1 marks the address as
    locally administered so it won't collide with a real OUI.

    Args:
        first_byte_hex: Two hex chars, e.g. ``"A4"``.

    Returns:
        Modified two hex chars.
    """
    b = int(first_byte_hex, 16)
    b &= 0xFE   # clear multicast bit (LSB)
    b |= 0x02   # set locally-administered bit
    return f"{b:02X}"


def generate_random_mac(vendor_prefix: Optional[str] = None, *, locally_administered: bool = True) -> str:
    """Generate a cryptographically random MAC address.

    Args:
        vendor_prefix: Optional OUI prefix like ``"A4:C3:F0"``. If ``None``,
            the first three octets are randomized.
        locally_administered: If ``True`` (default) the LA bit in the first
            octet is set so the address is clearly locally administered and
            won't clash with a real device OUI.

    Returns:
        MAC address string, e.g. ``"A4:C3:F0:7E:2A:91"``.

    Example::

        >>> mac = generate_random_mac()          # fully random
        >>> mac = generate_random_mac("Apple")   # Apple OUI prefix
        >>> mac = generate_random_mac("A4:C3:F0") # specific prefix
    """
    if vendor_prefix and ":" in vendor_prefix:
        # Caller passed a raw OUI "A4:C3:F0"
        prefix = vendor_prefix
    elif vendor_prefix:
        # Caller passed a vendor name "Apple"
        prefix = get_vendor_prefix(vendor_prefix) or ":".join(
            f"{random.randint(0, 255):02X}" for _ in range(3)
        )
    else:
        prefix = ":".join(f"{random.randint(0, 255):02X}" for _ in range(3))

    suffix = ":".join(f"{random.randint(0, 255):02X}" for _ in range(3))
    mac = f"{prefix}:{suffix}"

    if locally_administered:
        parts = mac.split(":")
        parts[0] = _make_unicast_locally_administered(parts[0])
        mac = ":".join(parts)

    return mac.upper()


def get_current_mac(interface: str) -> Optional[str]:
    """Read the current MAC address of a network interface.

    Args:
        interface: Interface name, e.g. ``"wlan0"``, ``"eth0"``.

    Returns:
        MAC address string, or ``None`` on failure.

    Example::

        >>> get_current_mac("wlan0")
        '74:DA:38:XX:XX:XX'
    """
    try:
        result = subprocess.run(
            ["ip", "link", "show", interface],
            capture_output=True, text=True, timeout=5,
        )
        for line in result.stdout.splitlines():
            if "link/ether" in line:
                return line.strip().split()[1].upper()
    except Exception:
        pass
    # Fallback: sysfs
    try:
        sysfs = Path(f"/sys/class/net/{interface}/address")
        if sysfs.exists():
            return sysfs.read_text().strip().upper()
    except Exception:
        pass
    return None


def get_permanent_mac(interface: str) -> Optional[str]:
    """Read the hardware-burned permanent MAC using ``ethtool -P``.

    Args:
        interface: Interface name.

    Returns:
        Permanent MAC string, or ``None`` if ethtool is unavailable.

    Example::

        >>> get_permanent_mac("wlan0")
        '74:DA:38:AB:CD:EF'
    """
    try:
        result = subprocess.run(
            ["ethtool", "-P", interface],
            capture_output=True, text=True, timeout=5,
        )
        if result.returncode == 0 and "Permanent address:" in result.stdout:
            mac = result.stdout.strip().split()[-1]
            return mac.upper() if validate_mac(mac) else None
    except Exception:
        pass
    return None


# ─────────────────────────────────────────────────────────────────────────────
# Core MACSpoofer class
# ─────────────────────────────────────────────────────────────────────────────

class MACSpoofer:
    """Full-featured MAC address manipulation engine.

    Features
    --------
    * **Random MAC** — generate a fully random or locally-administered address.
    * **Vendor spoof** — pick an OUI from a real vendor (Apple, Samsung, …).
    * **Clone** — copy the MAC discovered on another host via ARP.
    * **Restore** — return to the hardware-burned permanent address.
    * **Auto-restore** — atexit + signal handlers ensure cleanup on exit.
    * **Cycling mode** — rotate MAC every N seconds for IDS evasion.
    * **Multi-interface** — manage multiple interfaces independently.
    * **Session persistence** — original MACs are written to disk so a crash
      can be recovered on next startup.

    Usage::

        spoofer = MACSpoofer("wlan0")
        spoofer.spoof_random()               # random MAC
        spoofer.spoof_vendor("Apple")        # Apple-looking MAC
        spoofer.spoof_address("AA:BB:CC:DD:EE:FF")  # exact MAC
        spoofer.spoof_clone("192.168.1.5")   # copy victim's MAC via ARP
        spoofer.start_cycling(interval=30)   # rotate every 30s
        spoofer.stop_cycling()
        spoofer.restore()                    # back to original
    """

    def __init__(self, interface: str, session_dir: Optional[str] = None):
        """
        Args:
            interface: Network interface to manage, e.g. ``"wlan0"``.
            session_dir: Optional directory for persisting original MAC.
                Defaults to ``output/sessions/mac_spoofer/``.
        """
        self.interface = interface
        self.session_dir = Path(session_dir or "output/sessions/mac_spoofer")
        self.session_dir.mkdir(parents=True, exist_ok=True)

        self._original_mac: Optional[str] = None
        self._cycling = False
        self._cycle_thread: Optional[threading.Thread] = None
        self._cycle_interval: int = 30

        self._register_cleanup()

    # ── Private helpers ───────────────────────────────────────────────────────

    def _register_cleanup(self) -> None:
        """Register atexit + signal handlers for auto-restore."""
        atexit.register(self._atexit_restore)
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                signal.signal(sig, self._signal_handler)
            except (OSError, ValueError):
                pass  # Running in non-main thread; signals not applicable

    def _signal_handler(self, signum, frame) -> None:
        self._atexit_restore()
        raise SystemExit(0)

    def _atexit_restore(self) -> None:
        """Silently restore MAC on exit if it was changed."""
        with _RESTORE_LOCK:
            if self._cycling:
                self._cycling = False
            orig = self._original_mac or _ORIGINAL_MACS.get(self.interface)
            if orig:
                try:
                    self._apply_mac(orig, silent=True)
                except Exception:
                    pass

    def _save_original(self, mac: str) -> None:
        """Persist original MAC to disk so crashes can be recovered."""
        self._original_mac = mac
        _ORIGINAL_MACS[self.interface] = mac
        record = self.session_dir / f"original_{self.interface}.txt"
        record.write_text(mac)

    def _load_saved_original(self) -> Optional[str]:
        """Load persisted original MAC from disk (crash recovery)."""
        record = self.session_dir / f"original_{self.interface}.txt"
        if record.exists():
            mac = record.read_text().strip()
            if validate_mac(mac):
                return mac
        return None

    def _apply_mac(self, mac: str, *, silent: bool = False) -> bool:
        """Low-level: bring iface down → set MAC → bring up → verify.

        Args:
            mac: Target MAC address.
            silent: If ``True``, suppress all subprocess errors.

        Returns:
            ``True`` if the MAC was verified after application.
        """
        cmds = [
            ["ip", "link", "set", self.interface, "down"],
            ["ip", "link", "set", self.interface, "address", mac],
            ["ip", "link", "set", self.interface, "up"],
        ]
        for cmd in cmds:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            if r.returncode != 0 and not silent:
                raise RuntimeError(f"Command failed: {' '.join(cmd)}\n{r.stderr.strip()}")
        # Verify
        current = get_current_mac(self.interface)
        return current is not None and current.upper() == mac.upper()

    # ── Public API ────────────────────────────────────────────────────────────

    def get_info(self) -> dict:
        """Return current state information about the interface.

        Returns:
            Dict with keys: ``interface``, ``current_mac``, ``original_mac``,
            ``vendor``, ``permanent_mac``.

        Example::

            >>> info = spoofer.get_info()
            >>> print(info["vendor"])
            'Apple'
        """
        current = get_current_mac(self.interface)
        original = self._original_mac or self._load_saved_original() or get_permanent_mac(self.interface)
        return {
            "interface":    self.interface,
            "current_mac":  current or "N/A",
            "original_mac": original or "N/A",
            "vendor":       lookup_vendor(current) if current else "Unknown",
            "permanent_mac": get_permanent_mac(self.interface) or "N/A",
            "cycling":      self._cycling,
            "cycle_interval": self._cycle_interval,
        }

    def spoof_random(self, *, locally_administered: bool = True) -> str:
        """Apply a fully random MAC address to the interface.

        The LA bit is set by default, marking the address as locally
        administered (a good practice for pentest evasion).

        Args:
            locally_administered: Set the LA bit (default ``True``).

        Returns:
            The new MAC address that was applied.

        Example::

            >>> new_mac = spoofer.spoof_random()
            >>> print(new_mac)   # e.g. "02:3F:A1:7C:22:BD"
        """
        self._ensure_original_saved()
        mac = generate_random_mac(locally_administered=locally_administered)
        if not self._apply_mac(mac):
            raise RuntimeError(f"MAC change to {mac} could not be verified")
        return mac

    def spoof_vendor(self, vendor: str) -> str:
        """Apply a MAC address using a real vendor's OUI prefix.

        Useful to impersonate a specific device type (e.g., make the
        attacker's card look like an Apple device on the network).

        Args:
            vendor: Vendor name from the OUI database, e.g. ``"Apple"``,
                ``"Samsung"``, ``"Cisco"``. Partial matches supported.

        Returns:
            The new MAC address that was applied.

        Raises:
            ValueError: If the vendor is not found in the database.

        Example::

            >>> mac = spoofer.spoof_vendor("Apple")
            >>> print(mac)   # e.g. "A4:C3:F0:1A:2B:3C"
        """
        self._ensure_original_saved()
        prefix = get_vendor_prefix(vendor)
        if prefix is None:
            raise ValueError(
                f"Vendor '{vendor}' not found. Run `netrecon --cli spoof mac --list-vendors` to see options."
            )
        mac = generate_random_mac(vendor_prefix=prefix, locally_administered=False)
        if not self._apply_mac(mac):
            raise RuntimeError(f"MAC change to {mac} could not be verified")
        return mac

    def spoof_address(self, mac: str) -> bool:
        """Apply a specific MAC address.

        Args:
            mac: Exact MAC address to set, e.g. ``"AA:BB:CC:DD:EE:FF"``.

        Returns:
            ``True`` on success.

        Raises:
            ValueError: If the MAC format is invalid.

        Example::

            >>> spoofer.spoof_address("DE:AD:BE:EF:CA:FE")
        """
        if not validate_mac(mac):
            raise ValueError(f"Invalid MAC format: '{mac}'. Expected XX:XX:XX:XX:XX:XX")
        self._ensure_original_saved()
        return self._apply_mac(mac.upper())

    def spoof_clone(self, target_ip: str) -> str:
        """Clone the MAC address of another host by sending an ARP request.

        Discovers the target's MAC via ARP cache or live ARP probe, then
        applies that MAC to the local interface.

        Args:
            target_ip: IPv4 address of the host to clone, e.g. ``"192.168.1.5"``.

        Returns:
            The cloned MAC address.

        Raises:
            RuntimeError: If ARP resolution fails.

        Example::

            >>> mac = spoofer.spoof_clone("192.168.1.5")
            >>> print(mac)   # e.g. "A4:C3:F0:1A:2B:3C"  (victim's MAC)
        """
        self._ensure_original_saved()
        target_mac = self._arp_resolve(target_ip)
        if not target_mac:
            raise RuntimeError(
                f"Could not resolve MAC for {target_ip}. "
                "Ensure the host is reachable and try again."
            )
        if not self._apply_mac(target_mac):
            raise RuntimeError(f"Failed to apply cloned MAC {target_mac}")
        return target_mac

    def restore(self) -> bool:
        """Restore the original hardware MAC address.

        Tries three methods in order:
        1. In-memory ``_original_mac`` stored when first spoofed.
        2. Disk-persisted original (crash recovery).
        3. ``ethtool -P`` to read the hardware-burned address.

        Returns:
            ``True`` if restored successfully.

        Example::

            >>> spoofer.restore()
            True
        """
        self.stop_cycling()
        orig = (
            self._original_mac
            or self._load_saved_original()
            or get_permanent_mac(self.interface)
        )
        if not orig:
            raise RuntimeError(
                "Cannot determine original MAC. "
                "No saved record and ethtool returned nothing."
            )
        ok = self._apply_mac(orig)
        if ok:
            # Clear persisted record
            record = self.session_dir / f"original_{self.interface}.txt"
            record.unlink(missing_ok=True)
            self._original_mac = None
            _ORIGINAL_MACS.pop(self.interface, None)
        return ok

    def start_cycling(self, interval: int = 30, vendor: Optional[str] = None) -> None:
        """Start automatic MAC rotation every ``interval`` seconds.

        Useful for IDS/IPS evasion: the adapter presents a different hardware
        identity on every cycle, making traffic correlation harder.

        Args:
            interval: Seconds between rotations (minimum 5).
            vendor: If set, cycle through MACs for this vendor only.
                Otherwise fully random MACs are used.

        Example::

            >>> spoofer.start_cycling(interval=60, vendor="Apple")
            >>> # ... do stuff ...
            >>> spoofer.stop_cycling()
        """
        if interval < 5:
            raise ValueError("Cycle interval must be at least 5 seconds.")
        self._ensure_original_saved()
        self._cycling = True
        self._cycle_interval = interval

        def _loop():
            while self._cycling:
                try:
                    if vendor:
                        self.spoof_vendor(vendor)
                    else:
                        self.spoof_random()
                except Exception:
                    pass
                time.sleep(interval)

        self._cycle_thread = threading.Thread(target=_loop, daemon=True, name=f"mac-cycle-{self.interface}")
        self._cycle_thread.start()

    def stop_cycling(self) -> None:
        """Stop MAC cycling if running.

        Example::

            >>> spoofer.stop_cycling()
        """
        self._cycling = False
        if self._cycle_thread and self._cycle_thread.is_alive():
            self._cycle_thread.join(timeout=5)
        self._cycle_thread = None

    def install_udev_rule(self, mac: str) -> bool:
        """Write a udev rule so the MAC persists across reboots.

        Creates ``/etc/udev/rules.d/72-mac-spoof-<iface>.rules``.
        **Requires root.** The rule uses the ATTR{address} match for the
        interface name to apply the address at link-up time.

        Args:
            mac: MAC address to make persistent.

        Returns:
            ``True`` on success.

        Example::

            >>> spoofer.install_udev_rule("A4:C3:F0:1A:2B:3C")
        """
        rule_content = (
            f'ACTION=="add", SUBSYSTEM=="net", ATTR{{address}}=="{get_current_mac(self.interface) or "*"}", '
            f'RUN+="/usr/bin/ip link set %k address {mac}"\n'
        )
        rule_path = Path(f"/etc/udev/rules.d/72-mac-spoof-{self.interface}.rules")
        try:
            rule_path.write_text(rule_content)
            subprocess.run(["udevadm", "control", "--reload-rules"], check=True, timeout=5)
            return True
        except (PermissionError, subprocess.CalledProcessError, OSError):
            return False

    def remove_udev_rule(self) -> bool:
        """Remove the persistent udev MAC rule if it exists.

        Returns:
            ``True`` if removed, ``False`` if not found.
        """
        rule_path = Path(f"/etc/udev/rules.d/72-mac-spoof-{self.interface}.rules")
        if rule_path.exists():
            rule_path.unlink()
            subprocess.run(["udevadm", "control", "--reload-rules"], timeout=5)
            return True
        return False

    # ── Internal helpers ──────────────────────────────────────────────────────

    def _ensure_original_saved(self) -> None:
        """Save the original MAC the first time any spoofing is performed."""
        if not self._original_mac:
            mac = get_current_mac(self.interface)
            if mac:
                self._save_original(mac)

    @staticmethod
    def _arp_resolve(ip: str) -> Optional[str]:
        """Resolve an IP to a MAC via ARP cache or live Scapy probe.

        Args:
            ip: IPv4 address to resolve.

        Returns:
            MAC string or ``None``.
        """
        # 1. Check kernel ARP table first (fast, no traffic)
        try:
            result = subprocess.run(["arp", "-n", ip], capture_output=True, text=True, timeout=5)
            for line in result.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 3:
                    mac_candidate = parts[2]
                    if validate_mac(mac_candidate):
                        return mac_candidate.upper()
        except Exception:
            pass

        # 2. Live ARP probe via Scapy
        try:
            from scapy.all import ARP, Ether, srp
            pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip)
            answered, _ = srp(pkt, timeout=2, verbose=False)
            if answered:
                return answered[0][1].hwsrc.upper()
        except Exception:
            pass

        return None
