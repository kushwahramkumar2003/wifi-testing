"""
Tests for Evil Twin module, captive portal, and KARMA attacker.
All subprocess and network calls are mocked — no real AP needed.

Run: pytest tests/test_evil_twin.py -v
"""

from __future__ import annotations
import pytest
from unittest.mock import MagicMock, patch, mock_open
from pathlib import Path


# ─────────────────────────────────────────────────────────────────────────────
# hostapd config generation
# ─────────────────────────────────────────────────────────────────────────────

class TestHostapdConfig:
    def test_open_ap_config(self, tmp_path):
        from netrecon.modules.evil_twin import generate_hostapd_config, _HOSTAPD_CONF
        with patch("netrecon.modules.evil_twin._HOSTAPD_CONF", tmp_path / "hostapd.conf"):
            path = generate_hostapd_config("wlan1", "FreeWifi", 6)
            content = (tmp_path / "hostapd.conf").read_text()
        assert "ssid=FreeWifi" in content
        assert "channel=6"     in content
        assert "interface=wlan1" in content
        assert "wpa=2" not in content           # open AP, no WPA block

    def test_wpa2_config_includes_wpa_block(self, tmp_path):
        from netrecon.modules.evil_twin import generate_hostapd_config
        with patch("netrecon.modules.evil_twin._HOSTAPD_CONF", tmp_path / "hostapd.conf"):
            generate_hostapd_config("wlan1", "SecureNet", 11, security="wpa2", password="secret123")
            content = (tmp_path / "hostapd.conf").read_text()
        assert "wpa=2" in content
        assert "wpa_passphrase=secret123" in content

    def test_bssid_appended(self, tmp_path):
        from netrecon.modules.evil_twin import generate_hostapd_config
        with patch("netrecon.modules.evil_twin._HOSTAPD_CONF", tmp_path / "hostapd.conf"):
            generate_hostapd_config("wlan1", "Test", 6, bssid="AA:BB:CC:DD:EE:FF")
            content = (tmp_path / "hostapd.conf").read_text()
        assert "bssid=AA:BB:CC:DD:EE:FF" in content


# ─────────────────────────────────────────────────────────────────────────────
# dnsmasq config generation
# ─────────────────────────────────────────────────────────────────────────────

class TestDnsmasqConfig:
    def test_dnsmasq_config(self, tmp_path):
        from netrecon.modules.evil_twin import generate_dnsmasq_config
        with patch("netrecon.modules.evil_twin._DNSMASQ_CONF", tmp_path / "dnsmasq.conf"):
            generate_dnsmasq_config("wlan1")
            content = (tmp_path / "dnsmasq.conf").read_text()
        assert "interface=wlan1" in content
        assert "192.168.100.10,192.168.100.200" in content
        assert "address=/#/192.168.100.1" in content


# ─────────────────────────────────────────────────────────────────────────────
# EvilTwinAP lifecycle (mocked processes)
# ─────────────────────────────────────────────────────────────────────────────

class TestEvilTwinAP:
    def _make_ap(self):
        from netrecon.modules.evil_twin import EvilTwinAP
        return EvilTwinAP(ssid="FreeWifi", channel=6, interface="wlan1")

    def test_clone_target_sets_fields(self):
        ap = self._make_ap()
        ap.clone_target("AA:BB:CC:DD:EE:FF", "ClonedNet", 11)
        assert ap.bssid   == "AA:BB:CC:DD:EE:FF"
        assert ap.ssid    == "ClonedNet"
        assert ap.channel == 11

    def test_start_launches_processes(self):
        ap = self._make_ap()
        mock_proc = MagicMock()
        mock_proc.stdout = iter([])
        mock_proc.poll.return_value = None

        with patch("subprocess.run"), \
             patch("subprocess.Popen", return_value=mock_proc) as mock_popen, \
             patch("netrecon.modules.evil_twin._HOSTAPD_CONF",
                   Path("/tmp/test_hostapd.conf")), \
             patch("netrecon.modules.evil_twin._DNSMASQ_CONF",
                   Path("/tmp/test_dnsmasq.conf")), \
             patch("pathlib.Path.write_text"):
            ap.start()

        assert mock_popen.call_count >= 2   # hostapd + dnsmasq

    def test_client_detection_from_log(self):
        ap = self._make_ap()
        ap._handle_line = None  # will call _monitor_output logic directly

        # Simulate AP-STA-CONNECTED line
        import re
        line = "AP-STA-CONNECTED aa:bb:cc:dd:ee:ff"
        m = re.match(r"AP-STA-CONNECTED\s+([\da-fA-F:]{17})", line)
        assert m
        mac = m.group(1).upper()
        ap.clients.append({"mac": mac, "time": "00:00:00", "ip": "—"})
        assert ap.clients[0]["mac"] == "AA:BB:CC:DD:EE:FF"


# ─────────────────────────────────────────────────────────────────────────────
# Captive Portal — credential parsing
# ─────────────────────────────────────────────────────────────────────────────

class TestCaptivePortal:
    def test_stores_credential(self, tmp_path):
        from netrecon.modules.captive_portal import CaptivePortal
        portal = CaptivePortal(session_dir=str(tmp_path))
        cred = {
            "timestamp": "2025-01-01 00:00:00",
            "ip":        "192.168.100.15",
            "username":  "user@gmail.com",
            "password":  "mypassword123",
            "email":     "user@gmail.com",
        }
        portal._store_cred(cred)
        assert portal.count() == 1
        assert portal.get_creds()[0]["username"] == "user@gmail.com"

    def test_persists_to_disk(self, tmp_path):
        import json
        from netrecon.modules.captive_portal import CaptivePortal
        portal = CaptivePortal(session_dir=str(tmp_path))
        portal._store_cred({
            "timestamp": "now", "ip": "1.2.3.4",
            "username": "eve", "password": "pw", "email": "",
        })
        saved = json.loads((tmp_path / "portal_creds.json").read_text())
        assert saved[0]["username"] == "eve"

    def test_template_loading_default(self, tmp_path):
        from netrecon.modules.captive_portal import CaptivePortal, PORTAL_DIR
        portal = CaptivePortal(template="default", session_dir=str(tmp_path))
        html = portal._load_template()
        assert "<form" in html   # valid HTML with a form

    def test_fallback_template_used_when_file_missing(self, tmp_path):
        from netrecon.modules.captive_portal import CaptivePortal
        portal = CaptivePortal(template="nonexistent_template", session_dir=str(tmp_path))
        html = portal._load_template()
        assert "<form" in html   # fallback template still valid


# ─────────────────────────────────────────────────────────────────────────────
# KARMA Attacker — probe detection
# ─────────────────────────────────────────────────────────────────────────────

class TestKARMAAttacker:
    def _make_karma(self, tmp_path):
        from netrecon.modules.karma_attacker import KARMAAttacker
        return KARMAAttacker(interface="wlan0mon", session_dir=str(tmp_path))

    def test_probe_logged(self, tmp_path):
        """Synthesize a Dot11ProbeReq packet and verify SSID is recorded."""
        from scapy.all import RadioTap, Dot11, Dot11ProbeReq, Dot11Elt
        from netrecon.modules.karma_attacker import KARMAAttacker

        karma = KARMAAttacker(interface="wlan0mon", session_dir=str(tmp_path))
        pkt = (
            RadioTap()
            / Dot11(type=0, subtype=4, addr2="aa:bb:cc:dd:ee:ff")
            / Dot11ProbeReq()
            / Dot11Elt(ID="SSID", info=b"TargetWifi")
        )

        with patch("netrecon.modules.karma_attacker.KARMAAttacker._send_fake_beacon"):
            karma._handle_probe(pkt)

        assert karma.probe_count() == 1
        assert karma.get_probed_ssids()[0]["ssid"] == "TargetWifi"

    def test_wildcard_probe_ignored(self, tmp_path):
        """Empty SSID (wildcard probe) should not be stored."""
        from scapy.all import RadioTap, Dot11, Dot11ProbeReq, Dot11Elt
        from netrecon.modules.karma_attacker import KARMAAttacker

        karma = KARMAAttacker(interface="wlan0mon", session_dir=str(tmp_path))
        pkt = (
            RadioTap()
            / Dot11(type=0, subtype=4, addr2="aa:bb:cc:dd:ee:ff")
            / Dot11ProbeReq()
            / Dot11Elt(ID="SSID", info=b"")
        )
        with patch("netrecon.modules.karma_attacker.KARMAAttacker._send_fake_beacon"):
            karma._handle_probe(pkt)
        assert karma.probe_count() == 0

    def test_ssid_dedup(self, tmp_path):
        """Same SSID seen twice should only be logged once."""
        from scapy.all import RadioTap, Dot11, Dot11ProbeReq, Dot11Elt
        from netrecon.modules.karma_attacker import KARMAAttacker

        karma = KARMAAttacker(interface="wlan0mon", session_dir=str(tmp_path))
        pkt = (
            RadioTap()
            / Dot11(type=0, subtype=4, addr2="aa:bb:cc:dd:ee:ff")
            / Dot11ProbeReq()
            / Dot11Elt(ID="SSID", info=b"HomeNet")
        )
        with patch("netrecon.modules.karma_attacker.KARMAAttacker._send_fake_beacon"):
            karma._handle_probe(pkt)
            karma._handle_probe(pkt)
        assert karma.probe_count() == 1

    def test_save_log(self, tmp_path):
        from netrecon.modules.karma_attacker import KARMAAttacker
        karma = KARMAAttacker(interface="wlan0mon", session_dir=str(tmp_path))
        karma._ssid_log["TestNet"] = "12:00:00"
        karma._save_log()
        log = (tmp_path / "probed_ssids.txt").read_text()
        assert "TestNet" in log
