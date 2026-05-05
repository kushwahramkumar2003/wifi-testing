"""Beacon security analysis and scoring."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Optional


DEFAULT_SSIDS = {"linksys", "netgear", "dlink", "default", "tplink", "xfinitywifi", "belkin", "asus"}


@dataclass
class BeaconFinding:
    severity: str
    message: str


@dataclass
class BeaconAudit:
    bssid: str
    ssid: str
    channel: Optional[int]
    encryption: str
    pmf: bool
    wps: bool
    wps_version: Optional[str]
    score: int
    findings: list[BeaconFinding] = field(default_factory=list)


def _elt_iter(pkt):
    from scapy.all import Dot11Elt
    elt = pkt.getlayer(Dot11Elt)
    while elt:
        yield elt
        elt = elt.payload.getlayer(Dot11Elt)


def parse_beacon(pkt) -> Optional[dict]:
    try:
        from scapy.all import Dot11, Dot11Beacon
        from netrecon.modules.wps_attacker import detect_wps_from_beacon
        if not pkt.haslayer(Dot11Beacon):
            return None
        ssid = ""
        channel = None
        has_rsn = has_wpa = False
        has_tkip = False
        pmf = False
        for elt in _elt_iter(pkt):
            info = bytes(elt.info or b"")
            if elt.ID == 0:
                ssid = info.decode("utf-8", errors="ignore")
            elif elt.ID == 3 and info:
                channel = info[0]
            elif elt.ID == 48:
                has_rsn = True
                has_tkip = has_tkip or b"\x00\x0f\xac\x02" in info
                pmf = len(info) > 20 and bool(info[-2] & 0x80)
            elif elt.ID == 221 and info[:4] == b"\x00\x50\xf2\x01":
                has_wpa = True
                has_tkip = has_tkip or b"\x00\x50\xf2\x02" in info
        cap = str(pkt[Dot11Beacon].cap).upper()
        encryption = "WEP" if "privacy" in cap.lower() and not (has_rsn or has_wpa) else "WPA2" if has_rsn else "WPA" if has_wpa else "OPN"
        wps = detect_wps_from_beacon(pkt)
        return {
            "bssid": (pkt[Dot11].addr3 or pkt[Dot11].addr2 or "").upper(),
            "ssid": ssid,
            "channel": channel,
            "encryption": encryption,
            "tkip": has_tkip,
            "pmf": pmf,
            "wps": wps["wps"],
            "wps_version": wps["version"],
        }
    except Exception:
        return None


def score_beacon(ap: dict) -> BeaconAudit:
    score = 100
    findings: list[BeaconFinding] = []
    enc = str(ap.get("encryption", "OPN")).upper()
    ssid = (ap.get("ssid") or "").strip()

    def add(sev: str, points: int, msg: str) -> None:
        nonlocal score
        score = max(0, score - points)
        findings.append(BeaconFinding(sev, msg))

    if enc in ("OPN", "OPEN"):
        add("critical", 45, "Open network has no encryption")
    elif "WEP" in enc:
        add("critical", 55, "WEP is cryptographically broken")
    elif enc == "WPA":
        add("warning", 25, "Legacy WPA detected")
    if ap.get("tkip"):
        add("warning", 15, "TKIP cipher detected")
    if not ap.get("pmf"):
        add("warning", 15, "PMF/802.11w not advertised")
    if ap.get("wps") and str(ap.get("wps_version") or "").startswith("1."):
        add("critical", 25, "WPS 1.0 likely Pixie Dust vulnerable")
    elif ap.get("wps"):
        add("warning", 10, "WPS enabled")
    if not ssid:
        add("warning", 10, "Hidden SSID; monitor for association leaks")
    elif ssid.lower() in DEFAULT_SSIDS:
        add("warning", 10, "Generic/default SSID may indicate default credentials")

    return BeaconAudit(
        bssid=ap.get("bssid", ""),
        ssid=ssid or "<hidden>",
        channel=ap.get("channel"),
        encryption=enc,
        pmf=bool(ap.get("pmf")),
        wps=bool(ap.get("wps")),
        wps_version=ap.get("wps_version"),
        score=score,
        findings=findings,
    )


class BeaconAuditor:
    def __init__(self, interface: str, on_audit=None):
        self.interface = interface
        self.on_audit = on_audit
        self._audits: dict[str, BeaconAudit] = {}
        self._sniffer = None

    def start(self) -> None:
        from scapy.all import AsyncSniffer
        self._sniffer = AsyncSniffer(iface=self.interface, prn=self._handle, store=False)
        self._sniffer.start()

    def stop(self) -> None:
        if self._sniffer and self._sniffer.running:
            self._sniffer.stop()

    def audits(self) -> list[BeaconAudit]:
        return sorted(self._audits.values(), key=lambda a: a.score)

    def _handle(self, pkt) -> None:
        ap = parse_beacon(pkt)
        if not ap:
            return
        audit = score_beacon(ap)
        self._audits[audit.bssid] = audit
        if self.on_audit:
            self.on_audit(audit)
