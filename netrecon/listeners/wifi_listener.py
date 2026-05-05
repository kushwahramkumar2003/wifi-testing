"""
NetRecon — 802.11 WiFi Frame Listener (Monitor Mode)
Parses management frames: Beacon, Probe Req/Resp, Auth, Deauth, Assoc.

Features:
  - Real-time SSID/BSSID discovery with channel and signal
  - Client association tracking (who is connected to which AP)
  - Deauth/Disassoc detection (possible deauth attack indicator)
  - Probe request collection (client device reconnaissance)

Requires: interface in monitor mode (use airmon-ng or iw to enable).

⚠  Only use on networks you own or have explicit written permission to test.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional


# ─────────────────────────────────────────────────────────────────────────────
# 802.11 frame type constants
# ─────────────────────────────────────────────────────────────────────────────

_MGMT_SUBTYPES = {
    0:  "Association Request",
    1:  "Association Response",
    2:  "Reassociation Request",
    3:  "Reassociation Response",
    4:  "Probe Request",
    5:  "Probe Response",
    8:  "Beacon",
    10: "Disassociation",
    11: "Authentication",
    12: "Deauthentication",
}


# ─────────────────────────────────────────────────────────────────────────────
# Data types
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class WiFiNetwork:
    """A discovered access point."""
    bssid:      str
    ssid:       str
    channel:    Optional[int]     = None
    signal:     Optional[int]     = None   # dBm from RadioTap
    enc:        str               = "OPN"  # WPA2, WPA, OPN
    first_seen: float             = field(default_factory=time.time)
    last_seen:  float             = field(default_factory=time.time)
    beacon_count: int             = 0
    clients:    List[str]         = field(default_factory=list)  # list of client MACs


@dataclass
class WiFiClient:
    """A wireless client device."""
    mac:        str
    associated_bssid: Optional[str] = None
    probe_ssids: List[str]          = field(default_factory=list)  # SSIDs it probed for
    first_seen: float               = field(default_factory=time.time)
    last_seen:  float               = field(default_factory=time.time)
    frame_count: int                = 0


@dataclass
class WiFiEvent:
    """A noteworthy 802.11 management event."""
    kind:        str   # "new_ap", "new_client", "deauth", "probe", "assoc"
    bssid:       Optional[str]
    client_mac:  Optional[str]
    ssid:        Optional[str]
    timestamp:   float = field(default_factory=time.time)
    description: str   = ""


# ─────────────────────────────────────────────────────────────────────────────
# WiFiListener
# ─────────────────────────────────────────────────────────────────────────────

class WiFiListener:
    """Non-blocking 802.11 management frame sniffer.

    Usage::

        listener = WiFiListener("wlan0mon")
        listener.start()

        time.sleep(30)
        for ap in listener.get_networks():
            print(ap.ssid, ap.bssid, ap.channel, ap.signal)
        for client in listener.get_clients():
            print(client.mac, client.associated_bssid)

        listener.stop()

    Args:
        interface: Monitor-mode interface (e.g. ``"wlan0mon"``).
        on_event:  Optional callback for each :class:`WiFiEvent`.
        channel:   If set, lock to this channel (otherwise hop via ``iwconfig``).
    """

    def __init__(
        self,
        interface: str,
        on_event: Optional[Callable[[WiFiEvent], None]] = None,
        channel: Optional[int] = None,
    ):
        self.interface = interface
        self.on_event  = on_event
        self.channel   = channel

        self._sniffer = None
        self._lock    = threading.Lock()
        self._running = False

        self._networks: Dict[str, WiFiNetwork] = {}  # bssid → WiFiNetwork
        self._clients:  Dict[str, WiFiClient]  = {}  # mac   → WiFiClient
        self._events:   List[WiFiEvent]        = []

    # ── Lifecycle ─────────────────────────────────────────────────────────────

    def start(self) -> None:
        """Start listening in a background thread."""
        from scapy.all import AsyncSniffer

        if self.channel:
            self._set_channel(self.channel)

        self._running = True
        self._sniffer = AsyncSniffer(
            iface=self.interface,
            filter="",   # capture all 802.11 frames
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

    def get_networks(self) -> List[WiFiNetwork]:
        """Return discovered APs sorted by signal strength."""
        with self._lock:
            nets = list(self._networks.values())
        nets.sort(key=lambda n: n.signal or -100, reverse=True)
        return nets

    def get_clients(self) -> List[WiFiClient]:
        """Return discovered clients."""
        with self._lock:
            return list(self._clients.values())

    def get_events(self) -> List[WiFiEvent]:
        with self._lock:
            return list(self._events)

    def get_stats(self) -> dict:
        with self._lock:
            return {
                "networks":  len(self._networks),
                "clients":   len(self._clients),
                "events":    len(self._events),
                "deauths":   sum(1 for e in self._events if e.kind == "deauth"),
            }

    # ── Internal ──────────────────────────────────────────────────────────────

    def _set_channel(self, ch: int) -> None:
        import subprocess
        try:
            subprocess.run(
                ["iwconfig", self.interface, "channel", str(ch)],
                capture_output=True, timeout=3,
            )
        except Exception:
            pass

    def _extract_signal(self, pkt) -> Optional[int]:
        """Extract dBm signal from RadioTap header."""
        try:
            from scapy.all import RadioTap
            if pkt.haslayer(RadioTap):
                # dBm_AntSignal field
                rt = pkt[RadioTap]
                if hasattr(rt, "dBm_AntSignal"):
                    return int(rt.dBm_AntSignal)
        except Exception:
            pass
        return None

    def _extract_channel(self, pkt) -> Optional[int]:
        """Try to extract channel from RadioTap or DS Parameter Set."""
        try:
            from scapy.all import RadioTap, Dot11Elt
            if pkt.haslayer(RadioTap):
                rt = pkt[RadioTap]
                if hasattr(rt, "Channel"):
                    freq = rt.Channel
                    if freq:
                        # Convert MHz to channel
                        if 2412 <= freq <= 2484:
                            return (freq - 2412) // 5 + 1
                        elif 5180 <= freq <= 5825:
                            return (freq - 5180) // 5 + 36
            # Fallback: DS Parameter Set
            elt = pkt.getlayer(Dot11Elt)
            while elt:
                if elt.ID == 3 and len(elt.info) == 1:
                    return elt.info[0]
                elt = elt.payload.getlayer(Dot11Elt)
        except Exception:
            pass
        return None

    def _extract_enc(self, pkt) -> str:
        """Determine encryption from capability/RSN/WPA IEs."""
        try:
            from scapy.all import Dot11Elt
            elt = pkt.getlayer(Dot11Elt)
            has_rsn = False
            has_wpa = False
            while elt:
                if elt.ID == 48:   # RSN (WPA2)
                    has_rsn = True
                elif elt.ID == 221 and elt.info[:4] == b"\x00\x50\xf2\x01":
                    has_wpa = True
                elt = elt.payload.getlayer(Dot11Elt)
            if has_rsn:
                return "WPA2"
            if has_wpa:
                return "WPA"
        except Exception:
            pass
        return "OPN"

    def _handle(self, pkt) -> None:
        try:
            from scapy.all import Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp
            from scapy.all import Dot11Deauth, Dot11Disas, Dot11AssoReq, Dot11AssoResp
            from scapy.all import Dot11Elt

            if not pkt.haslayer(Dot11):
                return

            dot11 = pkt[Dot11]
            fc_type    = dot11.type     # 0=Mgmt, 1=Ctrl, 2=Data
            fc_subtype = dot11.subtype

            if fc_type != 0:
                return  # Only management frames

            addr1 = (dot11.addr1 or "").upper()  # dst
            addr2 = (dot11.addr2 or "").upper()  # src
            addr3 = (dot11.addr3 or "").upper()  # BSSID

            signal  = self._extract_signal(pkt)

            # ── Beacon (subtype 8) ──────────────────────────────────────
            if pkt.haslayer(Dot11Beacon):
                ssid = ""
                try:
                    elt = pkt.getlayer(Dot11Elt)
                    while elt:
                        if elt.ID == 0:
                            ssid = elt.info.decode("utf-8", errors="replace").strip("\x00")
                            break
                        elt = elt.payload.getlayer(Dot11Elt)
                except Exception:
                    pass
                bssid = addr2 or addr3
                channel = self._extract_channel(pkt)
                enc     = self._extract_enc(pkt)
                self._update_network(bssid, ssid, channel, signal, enc, "beacon")
                return

            # ── Probe Response (subtype 5) ──────────────────────────────
            if pkt.haslayer(Dot11ProbeResp):
                ssid = ""
                try:
                    elt = pkt.getlayer(Dot11Elt)
                    while elt:
                        if elt.ID == 0:
                            ssid = elt.info.decode("utf-8", errors="replace").strip("\x00")
                            break
                        elt = elt.payload.getlayer(Dot11Elt)
                except Exception:
                    pass
                bssid = addr2
                channel = self._extract_channel(pkt)
                enc     = self._extract_enc(pkt)
                self._update_network(bssid, ssid, channel, signal, enc, "probe_resp")
                return

            # ── Probe Request (subtype 4) ───────────────────────────────
            if pkt.haslayer(Dot11ProbeReq):
                ssid = ""
                try:
                    elt = pkt.getlayer(Dot11Elt)
                    while elt:
                        if elt.ID == 0:
                            ssid = elt.info.decode("utf-8", errors="replace").strip("\x00")
                            break
                        elt = elt.payload.getlayer(Dot11Elt)
                except Exception:
                    pass
                client_mac = addr2
                self._update_client(client_mac, probe_ssid=ssid)
                return

            # ── Deauth / Disassoc ───────────────────────────────────────
            if pkt.haslayer(Dot11Deauth) or pkt.haslayer(Dot11Disas):
                reason = 0
                try:
                    layer = pkt[Dot11Deauth] if pkt.haslayer(Dot11Deauth) else pkt[Dot11Disas]
                    reason = layer.reason
                except Exception:
                    pass
                kind_str = "Deauth" if pkt.haslayer(Dot11Deauth) else "Disassoc"
                desc = f"{kind_str}: {addr2} → {addr1}  reason={reason}"
                with self._lock:
                    self._emit(WiFiEvent(
                        kind="deauth", bssid=addr3, client_mac=addr1,
                        ssid=None, description=desc,
                    ))
                return

            # ── Association Request (subtype 0) ─────────────────────────
            if pkt.haslayer(Dot11AssoReq):
                client_mac = addr2
                bssid      = addr1
                self._update_client(client_mac, assoc_bssid=bssid)
                with self._lock:
                    self._emit(WiFiEvent(
                        kind="assoc", bssid=bssid, client_mac=client_mac,
                        ssid=None, description=f"Association: {client_mac} → {bssid}",
                    ))

        except Exception:
            pass

    def _update_network(self, bssid: str, ssid: str, channel: Optional[int],
                         signal: Optional[int], enc: str, source: str) -> None:
        if not bssid:
            return
        now = time.time()
        with self._lock:
            if bssid in self._networks:
                net = self._networks[bssid]
                net.last_seen = now
                net.beacon_count += 1
                if ssid:
                    net.ssid = ssid
                if channel:
                    net.channel = channel
                if signal is not None:
                    net.signal = signal
            else:
                net = WiFiNetwork(
                    bssid=bssid, ssid=ssid,
                    channel=channel, signal=signal, enc=enc,
                    first_seen=now, last_seen=now, beacon_count=1,
                )
                self._networks[bssid] = net
                self._emit(WiFiEvent(
                    kind="new_ap", bssid=bssid, client_mac=None, ssid=ssid,
                    description=f"New AP: {ssid!r} {bssid} CH:{channel} {enc}",
                ))

    def _update_client(self, mac: str, probe_ssid: str = "",
                        assoc_bssid: Optional[str] = None) -> None:
        if not mac or mac == "FF:FF:FF:FF:FF:FF":
            return
        now = time.time()
        with self._lock:
            if mac in self._clients:
                c = self._clients[mac]
                c.last_seen = now
                c.frame_count += 1
                if probe_ssid and probe_ssid not in c.probe_ssids:
                    c.probe_ssids.append(probe_ssid)
                if assoc_bssid:
                    c.associated_bssid = assoc_bssid
                    # Also add client to network's client list
                    if assoc_bssid in self._networks:
                        net = self._networks[assoc_bssid]
                        if mac not in net.clients:
                            net.clients.append(mac)
            else:
                c = WiFiClient(
                    mac=mac, frame_count=1,
                    probe_ssids=[probe_ssid] if probe_ssid else [],
                    associated_bssid=assoc_bssid,
                )
                self._clients[mac] = c
                self._emit(WiFiEvent(
                    kind="new_client", bssid=assoc_bssid, client_mac=mac, ssid=probe_ssid,
                    description=f"New client: {mac}" + (f"  probing={probe_ssid!r}" if probe_ssid else ""),
                ))

    def _emit(self, event: WiFiEvent) -> None:
        """Record event and fire callback. Caller must hold _lock."""
        self._events.append(event)
        if self.on_event:
            try:
                self.on_event(event)
            except Exception:
                pass
