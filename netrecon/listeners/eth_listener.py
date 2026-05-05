"""
NetRecon — Ethernet / ARP Listener
Specialized sniffer for Layer-2 Ethernet frames and ARP analysis.

Features:
  - ARP table tracking (IP → MAC mapping)
  - Gratuitous ARP detection (possible ARP spoofing indicator)
  - ARP storm detection (threshold-based)
  - Thread-safe state, non-blocking via AsyncSniffer

⚠  Only use on networks you own or have explicit written permission to test.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional


# ─────────────────────────────────────────────────────────────────────────────
# Data types
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class ARPEntry:
    """One record in the live ARP table."""
    ip:         str
    mac:        str
    first_seen: float = field(default_factory=time.time)
    last_seen:  float = field(default_factory=time.time)
    count:      int   = 0
    is_spoofed: bool  = False   # True if MAC changed unexpectedly


@dataclass
class ARPEvent:
    """An ARP anomaly detected by the listener."""
    kind:        str   # "new", "changed", "gratuitous", "storm"
    ip:          str
    mac:         str
    old_mac:     Optional[str]
    timestamp:   float = field(default_factory=time.time)
    description: str   = ""


# ─────────────────────────────────────────────────────────────────────────────
# EthernetListener
# ─────────────────────────────────────────────────────────────────────────────

class EthernetListener:
    """Non-blocking Ethernet/ARP packet listener.

    Usage::

        listener = EthernetListener("eth0")
        listener.start()

        time.sleep(30)
        print(listener.get_arp_table())
        print(listener.get_events())

        listener.stop()

    Args:
        interface:       Network interface to listen on (e.g. ``"eth0"``).
        on_event:        Optional callback called with each :class:`ARPEvent`.
        storm_threshold: ARP packets per second to flag as a storm (default 50).
    """

    def __init__(
        self,
        interface: str,
        on_event: Optional[Callable[[ARPEvent], None]] = None,
        storm_threshold: int = 50,
    ):
        self.interface       = interface
        self.on_event        = on_event
        self.storm_threshold = storm_threshold

        self._sniffer   = None
        self._lock      = threading.Lock()
        self._running   = False

        # ARP state
        self._arp_table:   Dict[str, ARPEntry] = {}  # ip → entry
        self._events:      List[ARPEvent]       = []
        self._arp_counter: List[float]          = []  # timestamps for storm detection

    # ── Lifecycle ─────────────────────────────────────────────────────────────

    def start(self) -> None:
        """Begin listening in a background thread."""
        from scapy.all import AsyncSniffer
        self._running = True
        self._sniffer = AsyncSniffer(
            iface=self.interface,
            filter="arp",
            prn=self._handle,
            store=False,
        )
        self._sniffer.start()

    def stop(self) -> None:
        """Stop listening."""
        self._running = False
        if self._sniffer and self._sniffer.running:
            self._sniffer.stop()

    def is_running(self) -> bool:
        return bool(self._sniffer and self._sniffer.running)

    # ── Query API ─────────────────────────────────────────────────────────────

    def get_arp_table(self) -> List[ARPEntry]:
        """Return current ARP table snapshot (sorted by IP)."""
        with self._lock:
            return sorted(self._arp_table.values(), key=lambda e: e.ip)

    def get_events(self) -> List[ARPEvent]:
        """Return all anomaly events recorded so far."""
        with self._lock:
            return list(self._events)

    def get_stats(self) -> dict:
        with self._lock:
            return {
                "total_hosts":     len(self._arp_table),
                "spoofed_entries": sum(1 for e in self._arp_table.values() if e.is_spoofed),
                "total_events":    len(self._events),
                "arp_rate_pps":    self._current_arp_rate(),
            }

    # ── Internal ──────────────────────────────────────────────────────────────

    def _current_arp_rate(self) -> float:
        """ARP packets per second over the last 5 seconds."""
        now = time.time()
        self._arp_counter = [t for t in self._arp_counter if now - t < 5]
        return len(self._arp_counter) / 5.0

    def _handle(self, pkt) -> None:
        try:
            from scapy.all import ARP
            if not pkt.haslayer(ARP):
                return

            arp = pkt[ARP]
            src_ip  = arp.psrc
            src_mac = arp.hwsrc.upper()
            dst_ip  = arp.pdst
            op      = arp.op   # 1=request, 2=reply

        except Exception:
            return

        with self._lock:
            # Storm detection
            self._arp_counter.append(time.time())
            rate = self._current_arp_rate()
            if rate > self.storm_threshold:
                self._emit_event(ARPEvent(
                    kind="storm", ip=src_ip, mac=src_mac, old_mac=None,
                    description=f"ARP storm: {rate:.0f} pkt/s from {src_ip}",
                ))

            # Gratuitous ARP: sender says "my IP → my MAC" but pdst == psrc
            if op == 1 and src_ip == dst_ip:
                self._emit_event(ARPEvent(
                    kind="gratuitous", ip=src_ip, mac=src_mac, old_mac=None,
                    description=f"Gratuitous ARP from {src_mac} claiming {src_ip}",
                ))

            # Update ARP table on replies (op=2) and gratuitous (op=1 with own IP)
            if op == 2 or (op == 1 and src_ip):
                existing = self._arp_table.get(src_ip)
                if not existing:
                    entry = ARPEntry(ip=src_ip, mac=src_mac, count=1)
                    self._arp_table[src_ip] = entry
                    self._emit_event(ARPEvent(
                        kind="new", ip=src_ip, mac=src_mac, old_mac=None,
                        description=f"New host: {src_ip} → {src_mac}",
                    ))
                else:
                    existing.last_seen = time.time()
                    existing.count += 1
                    if existing.mac != src_mac:
                        # MAC changed — possible ARP spoofing
                        old = existing.mac
                        existing.mac = src_mac
                        existing.is_spoofed = True
                        self._emit_event(ARPEvent(
                            kind="changed", ip=src_ip, mac=src_mac, old_mac=old,
                            description=(
                                f"⚠ ARP MAC change! {src_ip}: "
                                f"{old} → {src_mac} (possible spoof)"
                            ),
                        ))

    def _emit_event(self, event: ARPEvent) -> None:
        """Record event and call callback (caller holds _lock)."""
        self._events.append(event)
        if self.on_event:
            try:
                self.on_event(event)
            except Exception:
                pass
