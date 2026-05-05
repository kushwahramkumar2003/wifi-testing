"""
NetRecon — Core Packet Sniffer Engine
Non-blocking AsyncSniffer wrapper with protocol dispatch, stats,
thread-safe packet queue, and PCAP export.
"""

from __future__ import annotations

import queue
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, List, Optional


# ─────────────────────────────────────────────────────────────────────────────
# Parsed packet envelope
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class ParsedPacket:
    """A decoded packet ready for display and storage."""
    index:     int
    timestamp: str
    src_ip:    str
    dst_ip:    str
    protocol:  str        # DNS / HTTP / FTP / SMTP / Telnet / ICMP / TLS / DHCP / NBNS / RAW
    length:    int
    info:      str        # One-line human-readable summary
    raw:       object     # Original Scapy packet
    cred:      Optional[dict] = None   # {"user": ..., "pass": ...} if credential found
    os_guess:  Optional[str]  = None


# ─────────────────────────────────────────────────────────────────────────────
# Stats tracker
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class SnifferStats:
    total_packets: int = 0
    total_bytes:   int = 0
    start_time:    float = field(default_factory=time.time)
    proto_counts:  dict = field(default_factory=dict)
    cred_count:    int = 0
    top_talkers:   dict = field(default_factory=dict)  # ip → pkt count

    def pps(self) -> float:
        elapsed = time.time() - self.start_time
        return self.total_packets / elapsed if elapsed > 0 else 0.0

    def bps(self) -> float:
        elapsed = time.time() - self.start_time
        return self.total_bytes / elapsed if elapsed > 0 else 0.0

    def record(self, pp: ParsedPacket) -> None:
        self.total_packets += 1
        self.total_bytes   += pp.length
        self.proto_counts[pp.protocol] = self.proto_counts.get(pp.protocol, 0) + 1
        if pp.src_ip:
            self.top_talkers[pp.src_ip] = self.top_talkers.get(pp.src_ip, 0) + 1
        if pp.cred:
            self.cred_count += 1

    def top_n_talkers(self, n: int = 5) -> list[tuple[str, int]]:
        return sorted(self.top_talkers.items(), key=lambda x: x[1], reverse=True)[:n]


# ─────────────────────────────────────────────────────────────────────────────
# Main Sniffer
# ─────────────────────────────────────────────────────────────────────────────

FILTER_PRESETS = {
    "web":         "tcp port 80 or tcp port 443 or tcp port 8080",
    "dns":         "udp port 53",
    "ftp":         "tcp port 21",
    "smtp":        "tcp port 25 or tcp port 587",
    "telnet":      "tcp port 23",
    "credentials": "tcp port 21 or tcp port 23 or tcp port 25 or tcp port 80 or tcp port 587",
    "dhcp":        "udp port 67 or udp port 68",
    "mdns":        "udp port 5353",
    "nbns":        "udp port 137",
    "icmp":        "icmp",
}

# Merge user-saved custom filters (from `netrecon sniff save-filter`)
def _load_user_filters() -> dict:
    try:
        import json
        from pathlib import Path
        cfg = Path.home() / ".netrecon" / "custom_filters.json"
        if cfg.exists():
            return json.loads(cfg.read_text())
    except Exception:
        pass
    return {}

FILTER_PRESETS = {**FILTER_PRESETS, **_load_user_filters()}



class PacketSniffer:
    """Non-blocking, protocol-aware packet capture engine.

    Usage::

        sniffer = PacketSniffer("eth0", filter_str="tcp port 80")
        sniffer.start()

        while sniffer.is_running():
            pkt = sniffer.get_packet(timeout=0.5)
            if pkt:
                print(pkt.protocol, pkt.info)

        sniffer.stop()
        sniffer.export_pcap("output/capture.pcap")
    """

    def __init__(
        self,
        interface:   str,
        filter_str:  str = "",
        max_packets: int = 0,
        output_file: Optional[str] = None,
        on_credential: Optional[Callable[[ParsedPacket], None]] = None,
    ):
        """
        Args:
            interface:     Network interface (e.g. ``"eth0"``, ``"wlan0mon"``).
            filter_str:    BPF filter expression, e.g. ``"tcp port 80"``.
                           Pass a preset name (``"web"``, ``"dns"``, ``"credentials"``…)
                           and it will be expanded automatically.
            max_packets:   Stop after N packets (0 = unlimited).
            output_file:   If set, auto-save PCAP here when stopped.
            on_credential: Optional callback called with ``ParsedPacket`` whenever
                           a credential is extracted (real-time alert).
        """
        self.interface    = interface
        self.filter_str   = FILTER_PRESETS.get(filter_str, filter_str)
        self.max_packets  = max_packets
        self.output_file  = output_file
        self.on_credential = on_credential

        self._sniffer     = None
        self._raw_packets: List = []
        self._parsed_q: queue.Queue[ParsedPacket] = queue.Queue()
        self._lock        = threading.Lock()
        self._paused      = threading.Event()
        self._paused.set()   # not paused initially
        self._counter     = 0
        self.stats        = SnifferStats()
        self._callbacks: List[Callable[[ParsedPacket], None]] = []

    # ── Lifecycle ─────────────────────────────────────────────────────────────

    def start(self) -> None:
        """Begin packet capture in a background thread."""
        from scapy.all import AsyncSniffer
        self._sniffer = AsyncSniffer(
            iface=self.interface,
            filter=self.filter_str,
            prn=self._handle_raw,
            count=self.max_packets,
            store=True,
        )
        self._sniffer.start()

    def stop(self) -> None:
        """Stop capture. Raw packets remain available for export."""
        if self._sniffer and self._sniffer.running:
            self._sniffer.stop()
            with self._lock:
                if self._sniffer.results:
                    self._raw_packets.extend(self._sniffer.results)
        if self.output_file:
            self.export_pcap(self.output_file)

    def pause(self) -> None:
        """Pause dispatching new packets to callbacks (capture continues)."""
        self._paused.clear()

    def resume(self) -> None:
        """Resume dispatching after a pause."""
        self._paused.set()

    def is_running(self) -> bool:
        return bool(self._sniffer and self._sniffer.running)

    # ── Callback API ──────────────────────────────────────────────────────────

    def add_callback(self, fn: Callable[[ParsedPacket], None]) -> None:
        """Register a function to be called for every parsed packet."""
        self._callbacks.append(fn)

    def get_packet(self, timeout: float = 0.1) -> Optional[ParsedPacket]:
        """Pop the next parsed packet from the queue (non-blocking).

        Returns ``None`` if no packet is available within ``timeout`` seconds.
        """
        try:
            return self._parsed_q.get(timeout=timeout)
        except queue.Empty:
            return None

    def get_stats(self) -> SnifferStats:
        return self.stats

    # ── PCAP ─────────────────────────────────────────────────────────────────

    def export_pcap(self, path: str) -> int:
        """Save all captured raw packets to a PCAP file.

        Args:
            path: Destination file path.

        Returns:
            Number of packets written.
        """
        from netrecon.listeners.pcap_writer import save_pcap
        with self._lock:
            pkts = list(self._raw_packets)
        return save_pcap(pkts, path)

    # ── Internal dispatch ─────────────────────────────────────────────────────

    def _handle_raw(self, pkt) -> None:
        """Called by AsyncSniffer for every captured packet."""
        with self._lock:
            self._raw_packets.append(pkt)

        if not self._paused.is_set():
            return   # paused — skip dispatch but keep raw

        pp = self._parse(pkt)
        self.stats.record(pp)
        self._parsed_q.put(pp)

        for cb in self._callbacks:
            try:
                cb(pp)
            except Exception:
                pass

        if pp.cred and self.on_credential:
            try:
                self.on_credential(pp)
            except Exception:
                pass

    def _parse(self, pkt) -> ParsedPacket:
        """Dispatch to the appropriate protocol parser."""
        from netrecon.modules import protocol_parsers as P

        self._counter += 1
        ts = time.strftime("%H:%M:%S")

        try:
            from scapy.all import IP, IPv6
            src = pkt[IP].src  if pkt.haslayer(IP)   else (pkt[IPv6].src if pkt.haslayer(IPv6) else "")
            dst = pkt[IP].dst  if pkt.haslayer(IP)   else (pkt[IPv6].dst if pkt.haslayer(IPv6) else "")
        except Exception:
            src = dst = ""

        length = len(pkt)
        proto  = "RAW"
        info   = ""
        cred   = None
        os_g   = None

        # Try parsers in priority order
        r = P.parse_dns(pkt)
        if r:
            proto = "DNS"
            info  = P.summarise_dns(r)

        elif (r := P.parse_http(pkt)):
            proto = "HTTP"
            info  = P.summarise_http(r)
            cred  = r.get("cred")

        elif (r := P.parse_ftp(pkt)):
            proto = "FTP"
            info  = f"{r['command']} {r['value']}"
            if r["command"] == "PASS":
                cred = {"user": "?", "pass": r["value"]}

        elif (r := P.parse_smtp(pkt)):
            proto = "SMTP"
            info  = f"{r['command']} {r['value']}"
            if r["command"] == "AUTH_DATA":
                cred = {"user": r["value"], "pass": ""}

        elif (r := P.parse_telnet(pkt)):
            proto = "Telnet"
            info  = f"data={r['data'][:30]!r}"

        elif (r := P.parse_icmp(pkt)):
            proto = "ICMP"
            info  = f"{r['type_name']} code={r['code']}"

        elif (r := P.parse_tls_sni(pkt)):
            proto = "TLS"
            info  = f"SNI={r['sni']}"

        elif (r := P.parse_dhcp(pkt)):
            proto = "DHCP"
            info  = f"{r['msg_type']} {r['hostname']} {r['requested_ip']}"

        elif (r := P.parse_nbns(pkt)):
            proto = r["protocol"]
            info  = f"name={r['name']}"

        else:
            # Try TCP/UDP label
            try:
                from scapy.all import TCP, UDP
                if pkt.haslayer(TCP):
                    proto = "TCP"
                    info  = f":{pkt[TCP].dport} flags={pkt['TCP'].flags}"
                elif pkt.haslayer(UDP):
                    proto = "UDP"
                    info  = f":{pkt['UDP'].dport}"
            except Exception:
                pass

        # Passive OS fingerprint on TCP SYN
        if proto in ("TCP", "HTTP"):
            os_g = P.fingerprint_os(pkt)

        return ParsedPacket(
            index=self._counter, timestamp=ts,
            src_ip=src, dst_ip=dst,
            protocol=proto, length=length,
            info=info, raw=pkt,
            cred=cred, os_guess=os_g,
        )
