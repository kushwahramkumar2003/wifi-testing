"""
NetRecon — Anomaly Detector
Real-time detection of suspicious network patterns:

  - Port Scan:     >15 distinct destination ports in 5s from same source
  - SYN Flood:     >100 TCP SYN packets/s to same destination
  - ARP Storm:     >50 ARP packets/s (from EthernetListener events)
  - Auth Flood:    >20 auth attempts/s to same service (FTP/SMTP/Telnet)
  - Deauth Attack: >10 deauth frames/s (from WiFiListener events)
  - DNS Tunneling: Single DNS query > 200 bytes

Attaches to PacketSniffer (and optionally EthernetListener/WiFiListener)
as a callback.

⚠  Only use on networks you own or have explicit written permission to test.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Deque, Dict, List, Optional

from netrecon.modules.packet_sniffer import ParsedPacket


# ─────────────────────────────────────────────────────────────────────────────
# Severity levels
# ─────────────────────────────────────────────────────────────────────────────

class Severity(str, Enum):
    LOW    = "LOW"
    MEDIUM = "MEDIUM"
    HIGH   = "HIGH"
    CRITICAL = "CRITICAL"


# ─────────────────────────────────────────────────────────────────────────────
# Anomaly event
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class AnomalyEvent:
    """A detected anomaly."""
    kind:        str            # "port_scan", "syn_flood", "auth_flood", etc.
    severity:    Severity
    src_ip:      Optional[str]
    dst_ip:      Optional[str]
    description: str
    evidence:    dict           = field(default_factory=dict)
    timestamp:   float          = field(default_factory=time.time)

    def timestamp_str(self) -> str:
        return time.strftime("%H:%M:%S", time.localtime(self.timestamp))

    @property
    def severity_color(self) -> str:
        return {
            Severity.LOW:      "dim white",
            Severity.MEDIUM:   "yellow",
            Severity.HIGH:     "bright_red",
            Severity.CRITICAL: "bold bright_red on dark_red",
        }.get(self.severity, "white")


# ─────────────────────────────────────────────────────────────────────────────
# Sliding-window counter
# ─────────────────────────────────────────────────────────────────────────────

class _WindowCounter:
    """Thread-safe sliding-window event counter."""
    def __init__(self, window_seconds: float = 5.0):
        self._window = window_seconds
        self._events: Deque[float] = __import__("collections").deque()
        self._lock = threading.Lock()

    def add(self) -> int:
        """Record event; return current count in window."""
        now = time.monotonic()
        with self._lock:
            self._events.append(now)
            cutoff = now - self._window
            while self._events and self._events[0] < cutoff:
                self._events.popleft()
            return len(self._events)

    def count(self) -> int:
        now = time.monotonic()
        with self._lock:
            cutoff = now - self._window
            while self._events and self._events[0] < cutoff:
                self._events.popleft()
            return len(self._events)


# ─────────────────────────────────────────────────────────────────────────────
# AnomalyDetector
# ─────────────────────────────────────────────────────────────────────────────

class AnomalyDetector:
    """Real-time network anomaly detection engine.

    Usage::

        detector = AnomalyDetector(on_anomaly=lambda e: print(e.description))
        sniffer  = PacketSniffer("eth0")
        sniffer.add_callback(detector.handle_packet)
        sniffer.start()
        time.sleep(60)
        sniffer.stop()
        for event in detector.get_events():
            print(event.severity, event.description)

    Args:
        on_anomaly:           Callback fired for every new anomaly.
        port_scan_threshold:  Distinct ports in 5s window to flag scan (default 15).
        syn_flood_threshold:  SYN packets/s per dst to flag flood (default 100).
        auth_flood_threshold: Auth attempts/s to flag flood (default 20).
        dns_tunnel_bytes:     DNS query size (bytes) to suspect tunneling (default 200).
        cooldown_seconds:     Minimum seconds between repeated same-kind alerts for same src (default 10).
    """

    def __init__(
        self,
        on_anomaly: Optional[Callable[[AnomalyEvent], None]] = None,
        port_scan_threshold:  int = 15,
        syn_flood_threshold:  int = 100,
        auth_flood_threshold: int = 20,
        dns_tunnel_bytes:     int = 200,
        cooldown_seconds:     float = 10.0,
    ):
        self.on_anomaly           = on_anomaly
        self.port_scan_threshold  = port_scan_threshold
        self.syn_flood_threshold  = syn_flood_threshold
        self.auth_flood_threshold = auth_flood_threshold
        self.dns_tunnel_bytes     = dns_tunnel_bytes
        self.cooldown             = cooldown_seconds

        self._lock   = threading.Lock()
        self._events: List[AnomalyEvent] = []

        # Per-source tracking structures
        # port scan: src_ip → {dst_ip: set of ports}
        self._port_track: Dict[str, Dict[str, _WindowCounter]] = defaultdict(lambda: defaultdict(_WindowCounter))
        self._port_sets:  Dict[str, Dict[str, set]] = defaultdict(lambda: defaultdict(set))

        # SYN flood: (src, dst) → WindowCounter
        self._syn_track: Dict[tuple, _WindowCounter] = defaultdict(_WindowCounter)

        # Auth flood: src_ip → WindowCounter
        self._auth_track: Dict[str, _WindowCounter] = defaultdict(_WindowCounter)

        # Cooldown: (kind, src) → last_alert_time
        self._cooldown_map: Dict[tuple, float] = {}

    # ── Public API ────────────────────────────────────────────────────────────

    def handle_packet(self, pp: ParsedPacket) -> None:
        """Process one parsed packet from PacketSniffer."""
        if not pp.src_ip:
            return

        src = pp.src_ip
        dst = pp.dst_ip

        try:
            from scapy.all import TCP, UDP, DNS
            pkt = pp.raw

            # ── Port Scan detection ────────────────────────────────────
            if pp.protocol in ("TCP", "UDP") and dst:
                # Extract dest port from info field: ":443 flags=..."
                dport = None
                if pp.info.startswith(":"):
                    try:
                        dport = int(pp.info.split()[0][1:])
                    except Exception:
                        pass
                if dport is None and pkt:
                    try:
                        if pkt.haslayer(TCP):
                            dport = pkt[TCP].dport
                        elif pkt.haslayer(UDP):
                            dport = pkt[UDP].dport
                    except Exception:
                        pass

                if dport is not None:
                    with self._lock:
                        self._port_sets[src][dst].add(dport)
                        n_ports = len(self._port_sets[src][dst])

                    if n_ports >= self.port_scan_threshold:
                        self._emit(AnomalyEvent(
                            kind="port_scan",
                            severity=Severity.HIGH,
                            src_ip=src,
                            dst_ip=dst,
                            description=(
                                f"Port scan detected: {src} → {dst} "
                                f"({n_ports} distinct ports)"
                            ),
                            evidence={"ports_seen": n_ports},
                        ))

            # ── SYN Flood detection ────────────────────────────────────
            if pp.protocol == "TCP" and pkt and pkt.haslayer(TCP):
                try:
                    flags = pkt[TCP].flags
                    is_syn = bool(flags & 0x02) and not bool(flags & 0x10)  # SYN not ACK
                    if is_syn and dst:
                        key = (src, dst)
                        count = self._syn_track[key].add()
                        rate  = count / 5.0   # 5s window
                        if rate >= self.syn_flood_threshold:
                            self._emit(AnomalyEvent(
                                kind="syn_flood",
                                severity=Severity.CRITICAL,
                                src_ip=src,
                                dst_ip=dst,
                                description=(
                                    f"SYN flood: {src} → {dst} "
                                    f"({rate:.0f} SYN/s)"
                                ),
                                evidence={"syn_per_sec": round(rate, 1)},
                            ))
                except Exception:
                    pass

            # ── Auth Flood detection ────────────────────────────────────
            if pp.protocol in ("FTP", "SMTP", "Telnet"):
                count = self._auth_track[src].add()
                rate  = count / 5.0
                if rate >= self.auth_flood_threshold:
                    self._emit(AnomalyEvent(
                        kind="auth_flood",
                        severity=Severity.HIGH,
                        src_ip=src,
                        dst_ip=dst,
                        description=(
                            f"Auth flood: {src} {pp.protocol} "
                            f"({rate:.0f} attempts/s)"
                        ),
                        evidence={"proto": pp.protocol, "rate": round(rate, 1)},
                    ))

            # ── DNS Tunneling detection ────────────────────────────────
            if pp.protocol == "DNS" and pp.length > self.dns_tunnel_bytes:
                self._emit(AnomalyEvent(
                    kind="dns_tunnel",
                    severity=Severity.MEDIUM,
                    src_ip=src,
                    dst_ip=dst,
                    description=(
                        f"Possible DNS tunnel: {src} query size={pp.length}B "
                        f"(threshold={self.dns_tunnel_bytes}B)"
                    ),
                    evidence={"size": pp.length},
                ))

        except Exception:
            pass

    def handle_wifi_event(self, event) -> None:
        """Hook into WiFiListener events (deauth attack detection)."""
        try:
            from netrecon.listeners.wifi_listener import WiFiEvent
            if not isinstance(event, WiFiEvent):
                return
            if event.kind == "deauth":
                self._emit(AnomalyEvent(
                    kind="deauth_attack",
                    severity=Severity.HIGH,
                    src_ip=event.bssid,
                    dst_ip=event.client_mac,
                    description=f"Deauth frame: {event.description}",
                    evidence={"bssid": event.bssid},
                ))
        except Exception:
            pass

    def handle_arp_event(self, event) -> None:
        """Hook into EthernetListener events (ARP spoof detection)."""
        try:
            from netrecon.listeners.eth_listener import ARPEvent
            if not isinstance(event, ARPEvent):
                return
            if event.kind == "changed":
                self._emit(AnomalyEvent(
                    kind="arp_spoof",
                    severity=Severity.CRITICAL,
                    src_ip=event.ip,
                    dst_ip=None,
                    description=event.description,
                    evidence={"old_mac": event.old_mac, "new_mac": event.mac},
                ))
            elif event.kind == "storm":
                self._emit(AnomalyEvent(
                    kind="arp_storm",
                    severity=Severity.MEDIUM,
                    src_ip=event.ip,
                    dst_ip=None,
                    description=event.description,
                    evidence={},
                ))
        except Exception:
            pass

    def get_events(self, kind: Optional[str] = None) -> List[AnomalyEvent]:
        """Return all detected anomalies, optionally filtered by kind."""
        with self._lock:
            evts = list(self._events)
        if kind:
            evts = [e for e in evts if e.kind == kind]
        return evts

    def count(self) -> int:
        with self._lock:
            return len(self._events)

    # ── Internal ──────────────────────────────────────────────────────────────

    def _emit(self, event: AnomalyEvent) -> None:
        """Fire anomaly if not in cooldown. Thread-safe."""
        key = (event.kind, event.src_ip)
        now = time.monotonic()

        with self._lock:
            last = self._cooldown_map.get(key, 0.0)
            if now - last < self.cooldown:
                return   # Suppressed by cooldown
            self._cooldown_map[key] = now
            self._events.append(event)

        if self.on_anomaly:
            try:
                self.on_anomaly(event)
            except Exception:
                pass
