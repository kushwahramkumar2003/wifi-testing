"""
NetRecon — Device Profiler
Tracks every discovered network device with fingerprinting details:
  MAC, IP, hostname (DHCP/NBNS/mDNS), OS (TCP SYN fingerprint),
  open ports seen, first/last seen timestamps.

Attaches to PacketSniffer as a callback; also usable standalone.
Results are saved to output/sessions/<id>/devices.json.

⚠  Only use on networks you own or have explicit written permission to test.
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from netrecon.modules.packet_sniffer import ParsedPacket


# ─────────────────────────────────────────────────────────────────────────────
# Device record
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class DeviceRecord:
    """All known information about a single network device."""
    ip:          str
    mac:         str                    = "Unknown"
    hostname:    Optional[str]          = None
    os_guess:    Optional[str]          = None
    open_ports:  List[int]              = field(default_factory=list)
    protocols:   List[str]              = field(default_factory=list)  # observed protocols
    first_seen:  float                  = field(default_factory=time.time)
    last_seen:   float                  = field(default_factory=time.time)
    packet_count: int                   = 0
    vendor:      Optional[str]          = None   # OUI vendor name

    def age_str(self) -> str:
        delta = time.time() - self.first_seen
        if delta < 60:
            return f"{delta:.0f}s"
        if delta < 3600:
            return f"{delta/60:.0f}m"
        return f"{delta/3600:.1f}h"

    def last_seen_str(self) -> str:
        delta = time.time() - self.last_seen
        if delta < 60:
            return f"{delta:.0f}s ago"
        if delta < 3600:
            return f"{delta/60:.0f}m ago"
        return f"{delta/3600:.1f}h ago"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["age"]       = self.age_str()
        d["last_seen_rel"] = self.last_seen_str()
        return d


# ─────────────────────────────────────────────────────────────────────────────
# DeviceProfiler
# ─────────────────────────────────────────────────────────────────────────────

class DeviceProfiler:
    """Passive device-discovery engine.

    Hooks into a :class:`PacketSniffer` as a callback and builds a live
    profile for each IP/MAC seen on the wire.

    Usage::

        profiler = DeviceProfiler(session_dir="output/sessions/lab")
        sniffer  = PacketSniffer("eth0")
        sniffer.add_callback(profiler.handle)
        sniffer.start()
        time.sleep(60)
        sniffer.stop()
        profiler.save()
        for dev in profiler.get_all():
            print(dev.ip, dev.hostname, dev.os_guess)

    Args:
        session_dir: Directory to write ``devices.json``.
        vendor_lookup: If True, resolve MAC OUI to vendor name (requires oui_vendors.json).
    """

    def __init__(
        self,
        session_dir: str = "output/sessions/profiler",
        vendor_lookup: bool = True,
    ):
        self._session_dir   = Path(session_dir)
        self._session_dir.mkdir(parents=True, exist_ok=True)
        self._vendor_lookup = vendor_lookup
        self._lock   = threading.Lock()
        self._devices: Dict[str, DeviceRecord] = {}   # ip → DeviceRecord

    # ── Public API ────────────────────────────────────────────────────────────

    def handle(self, pp: ParsedPacket) -> None:
        """Process a parsed packet from PacketSniffer."""
        if not pp.src_ip:
            return

        with self._lock:
            self._update(pp)

    def get_all(self) -> List[DeviceRecord]:
        """Return all device records sorted by first-seen time."""
        with self._lock:
            return sorted(self._devices.values(), key=lambda d: d.first_seen)

    def get(self, ip: str) -> Optional[DeviceRecord]:
        with self._lock:
            return self._devices.get(ip)

    def count(self) -> int:
        with self._lock:
            return len(self._devices)

    def save(self) -> Path:
        """Persist all devices to ``devices.json``."""
        path = self._session_dir / "devices.json"
        with self._lock:
            data = [d.to_dict() for d in self._devices.values()]
        path.write_text(json.dumps(data, indent=2))
        return path

    # ── Internal ──────────────────────────────────────────────────────────────

    def _update(self, pp: ParsedPacket) -> None:
        """Update or create device record. Caller holds _lock."""
        ip = pp.src_ip
        now = time.time()

        if ip not in self._devices:
            vendor = self._resolve_vendor(pp) if self._vendor_lookup else None
            rec = DeviceRecord(ip=ip, vendor=vendor)
            self._devices[ip] = rec
        else:
            rec = self._devices[ip]

        rec.last_seen   = now
        rec.packet_count += 1

        # Protocol tracking
        if pp.protocol and pp.protocol not in rec.protocols:
            rec.protocols.append(pp.protocol)

        # OS fingerprint (from TCP SYN via passive OS fingerprinting)
        if pp.os_guess and not rec.os_guess:
            rec.os_guess = pp.os_guess

        # Hostname from DHCP or NBNS/mDNS info field
        if not rec.hostname and pp.info:
            hostname = self._extract_hostname(pp)
            if hostname:
                rec.hostname = hostname

        # Open ports seen (from TCP/UDP traffic)
        self._extract_ports(pp, rec)

        # MAC from raw scapy packet
        if rec.mac == "Unknown":
            mac = self._extract_mac(pp)
            if mac:
                rec.mac = mac
                if self._vendor_lookup:
                    rec.vendor = self._lookup_vendor_for_mac(mac)

    def _extract_hostname(self, pp: ParsedPacket) -> Optional[str]:
        """Try to pull a hostname from DHCP/NBNS packet info."""
        info = pp.info
        if not info:
            return None
        # DHCP info contains "hostname" field
        if pp.protocol == "DHCP" and "hostname=" in info:
            try:
                return info.split("hostname=")[1].split()[0].strip()
            except Exception:
                pass
        # NBNS/mDNS: name=...
        if pp.protocol in ("NBNS", "mDNS") and "name=" in info:
            try:
                return info.split("name=")[1].split()[0].strip()
            except Exception:
                pass
        # DNS queries can reveal hostnames in reverse
        if pp.protocol == "DNS" and "PTR" in info:
            try:
                return info.split()[-1].rstrip(".")
            except Exception:
                pass
        return None

    def _extract_ports(self, pp: ParsedPacket, rec: DeviceRecord) -> None:
        """Extract destination port from TCP/UDP info field."""
        try:
            if pp.protocol in ("TCP", "UDP") and pp.info.startswith(":"):
                port_str = pp.info.split()[0][1:]   # e.g. ":443"
                port = int(port_str)
                if port not in rec.open_ports:
                    rec.open_ports.append(port)
        except Exception:
            pass

    def _extract_mac(self, pp: ParsedPacket) -> Optional[str]:
        """Extract source MAC from the raw scapy packet."""
        try:
            from scapy.all import Ether
            if pp.raw and pp.raw.haslayer(Ether):
                return pp.raw[Ether].src.upper()
        except Exception:
            pass
        return None

    def _resolve_vendor(self, pp: ParsedPacket) -> Optional[str]:
        """Get vendor via MAC OUI lookup at creation time."""
        mac = self._extract_mac(pp)
        if mac:
            return self._lookup_vendor_for_mac(mac)
        return None

    @staticmethod
    def _lookup_vendor_for_mac(mac: str) -> Optional[str]:
        try:
            from netrecon.modules.mac_spoofer import lookup_vendor
            v = lookup_vendor(mac)
            return v if v != "Unknown" else None
        except Exception:
            return None
