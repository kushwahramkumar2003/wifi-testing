"""802.11 probe request harvesting and hidden SSID uncloaking."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Callable, Optional

from netrecon.modules.mac_spoofer import lookup_vendor


def parse_probe_request(pkt) -> Optional[dict]:
    try:
        from scapy.all import Dot11, Dot11ProbeReq, Dot11Elt, RadioTap
        if not pkt.haslayer(Dot11ProbeReq):
            return None
        ssid = ""
        elt = pkt.getlayer(Dot11Elt)
        while elt:
            if elt.ID == 0:
                ssid = bytes(elt.info or b"").decode("utf-8", errors="ignore")
                break
            elt = elt.payload.getlayer(Dot11Elt)
        if not ssid:
            return None
        signal = None
        if pkt.haslayer(RadioTap) and hasattr(pkt[RadioTap], "dBm_AntSignal"):
            signal = int(pkt[RadioTap].dBm_AntSignal)
        mac = (pkt[Dot11].addr2 or "").upper()
        return {
            "mac": mac,
            "ssid": ssid,
            "signal": signal,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "vendor": lookup_vendor(mac),
        }
    except Exception:
        return None


class ProbeHarvester:
    def __init__(
        self,
        interface: str,
        session_dir: str = "output/sessions/probes",
        on_probe: Optional[Callable[[dict], None]] = None,
        karma: bool = False,
    ):
        self.interface = interface
        self.session_dir = Path(session_dir)
        self.session_dir.mkdir(parents=True, exist_ok=True)
        self.on_probe = on_probe
        self.karma = karma
        self._history: dict[str, dict] = {}
        self._sniffer = None
        self._karma = None

    def start(self) -> None:
        from scapy.all import AsyncSniffer
        if self.karma:
            from netrecon.modules.karma_attacker import KARMAAttacker
            self._karma = KARMAAttacker(self.interface, str(self.session_dir / "karma"))
            self._karma.start()
        self._sniffer = AsyncSniffer(iface=self.interface, prn=self._handle, store=False)
        self._sniffer.start()

    def stop(self) -> None:
        if self._sniffer and self._sniffer.running:
            self._sniffer.stop()
        if self._karma:
            self._karma.stop()
        self.save()

    def _handle(self, pkt) -> None:
        event = parse_probe_request(pkt)
        if not event:
            return
        dev = self._history.setdefault(event["mac"], {
            "MAC": event["mac"],
            "vendor": event["vendor"],
            "probed_ssids": [],
            "last_signal": event["signal"],
            "first_seen": event["timestamp"],
            "last_seen": event["timestamp"],
        })
        if event["ssid"] not in dev["probed_ssids"]:
            dev["probed_ssids"].append(event["ssid"])
        dev["last_seen"] = event["timestamp"]
        dev["last_signal"] = event["signal"]
        if self.on_probe:
            self.on_probe(event)

    def history(self) -> list[dict]:
        return sorted(self._history.values(), key=lambda d: d["last_seen"], reverse=True)

    def save(self) -> str:
        path = self.session_dir / "probe_history.json"
        path.write_text(json.dumps(self.history(), indent=2))
        return str(path)


class HiddenSSIDUncloaker:
    def __init__(self, interface: str, bssid: str, on_uncloak: Optional[Callable[[dict], None]] = None):
        self.interface = interface
        self.bssid = bssid.upper()
        self.on_uncloak = on_uncloak
        self._ssid: Optional[str] = None
        self._sniffer = None

    def start(self) -> None:
        from scapy.all import AsyncSniffer
        self._sniffer = AsyncSniffer(iface=self.interface, prn=self._handle, store=False)
        self._sniffer.start()

    def stop(self) -> None:
        if self._sniffer and self._sniffer.running:
            self._sniffer.stop()

    def result(self) -> Optional[str]:
        return self._ssid

    def _handle(self, pkt) -> None:
        try:
            from scapy.all import Dot11, Dot11AssoReq, Dot11ProbeResp, Dot11Elt
            if not pkt.haslayer(Dot11):
                return
            d = pkt[Dot11]
            if self.bssid not in {str(d.addr1).upper(), str(d.addr2).upper(), str(d.addr3).upper()}:
                return
            if not (pkt.haslayer(Dot11AssoReq) or pkt.haslayer(Dot11ProbeResp)):
                return
            elt = pkt.getlayer(Dot11Elt)
            while elt:
                if elt.ID == 0:
                    ssid = bytes(elt.info or b"").decode("utf-8", errors="ignore").strip()
                    if ssid:
                        self._ssid = ssid
                        if self.on_uncloak:
                            self.on_uncloak({"bssid": self.bssid, "ssid": ssid})
                    return
                elt = elt.payload.getlayer(Dot11Elt)
        except Exception:
            return
