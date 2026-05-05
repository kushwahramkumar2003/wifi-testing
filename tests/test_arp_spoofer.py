"""
Tests for MITM modules: ARPSpoofer, netfilter, HTTPInterceptor, SSLStripper.
All network-touching calls are mocked — no root or live interface needed.

Run: pytest tests/test_arp_spoofer.py -v
"""

from __future__ import annotations
import pytest
from unittest.mock import MagicMock, patch, call


# ─────────────────────────────────────────────────────────────────────────────
# ARPSpoofer — packet crafting and restore logic
# ─────────────────────────────────────────────────────────────────────────────

class TestARPSpoofer:
    def _make(self, tmp_path=None):
        from netrecon.modules.arp_spoofer import ARPSpoofer
        return ARPSpoofer(interface="eth0", interval=0.1)

    def test_add_target_resolves_macs(self):
        from netrecon.modules.arp_spoofer import ARPSpoofer
        with patch("netrecon.modules.arp_spoofer._resolve_mac", return_value="AA:BB:CC:DD:EE:FF"):
            s = ARPSpoofer("eth0")
            t = s.add_target("10.0.0.5", "10.0.0.1")
        assert t.victim_mac  == "AA:BB:CC:DD:EE:FF"
        assert t.gateway_mac == "AA:BB:CC:DD:EE:FF"

    def test_add_target_raises_on_unresolvable_victim(self):
        from netrecon.modules.arp_spoofer import ARPSpoofer
        with patch("netrecon.modules.arp_spoofer._resolve_mac", return_value=None):
            s = ARPSpoofer("eth0")
            with pytest.raises(RuntimeError, match="victim"):
                s.add_target("10.0.0.99", "10.0.0.1")

    def test_add_target_raises_on_unresolvable_gateway(self):
        from netrecon.modules.arp_spoofer import ARPSpoofer
        def side(ip):
            return "AA:BB:CC:DD:EE:FF" if ip == "10.0.0.5" else None
        with patch("netrecon.modules.arp_spoofer._resolve_mac", side_effect=side):
            s = ARPSpoofer("eth0")
            with pytest.raises(RuntimeError, match="gateway"):
                s.add_target("10.0.0.5", "10.0.0.1")

    def test_spoof_sends_arp_packets(self):
        from netrecon.modules.arp_spoofer import ARPSpoofer
        mac = "AA:BB:CC:DD:EE:FF"
        with patch("netrecon.modules.arp_spoofer._resolve_mac", return_value=mac), \
             patch("netrecon.modules.arp_spoofer._send_arp") as mock_send:
            s = ARPSpoofer("eth0", interval=0.05)
            s.add_target("10.0.0.5", "10.0.0.1")
            s.start()
            import time; time.sleep(0.2)
            s._running = False
        assert mock_send.call_count >= 2   # at least one poison round

    def test_restore_sends_corrective_packets(self):
        from netrecon.modules.arp_spoofer import ARPSpoofer
        mac = "AA:BB:CC:DD:EE:FF"
        with patch("netrecon.modules.arp_spoofer._resolve_mac", return_value=mac), \
             patch("netrecon.modules.arp_spoofer._send_arp") as mock_send:
            s = ARPSpoofer("eth0", interval=9999)
            s.add_target("10.0.0.5", "10.0.0.1")
            s._restore_all()
        # 2 calls, each count=4
        assert mock_send.call_count == 2
        calls_kwargs = [c.kwargs for c in mock_send.call_args_list]
        assert all(k.get("count") == 4 for k in calls_kwargs)

    def test_packets_sent_counter(self):
        from netrecon.modules.arp_spoofer import ARPSpoofer
        mac = "AA:BB:CC:DD:EE:FF"
        with patch("netrecon.modules.arp_spoofer._resolve_mac", return_value=mac), \
             patch("netrecon.modules.arp_spoofer._send_arp"):
            s = ARPSpoofer("eth0", interval=0.05)
            s.add_target("10.0.0.5", "10.0.0.1")
            s.start()
            import time; time.sleep(0.2)
            s._running = False
        assert s.packets_sent >= 2

    def test_add_subnet_skips_gateway(self):
        from netrecon.modules.arp_spoofer import ARPSpoofer
        mac = "AA:BB:CC:DD:EE:FF"
        with patch("netrecon.modules.arp_spoofer._resolve_mac", return_value=mac):
            s = ARPSpoofer("eth0")
            targets = s.add_subnet("10.0.0.1", "10.0.0.0/29")  # 6 hosts
        ips = [t.victim_ip for t in targets]
        assert "10.0.0.1" not in ips   # gateway excluded


# ─────────────────────────────────────────────────────────────────────────────
# netfilter — IP forwarding & iptables
# ─────────────────────────────────────────────────────────────────────────────

class TestNetfilter:
    def test_enable_ip_forward(self, tmp_path):
        fake = tmp_path / "ip_forward"
        fake.write_text("0")
        with patch("netrecon.engines.netfilter._IP_FORWARD_PATH", fake):
            from netrecon.engines import netfilter
            netfilter._FORWARD_WAS_ENABLED = None
            netfilter.enable_ip_forward()
            assert fake.read_text() == "1"

    def test_disable_restores_zero(self, tmp_path):
        fake = tmp_path / "ip_forward"
        fake.write_text("1")
        with patch("netrecon.engines.netfilter._IP_FORWARD_PATH", fake):
            from netrecon.engines import netfilter
            netfilter._FORWARD_WAS_ENABLED = False
            netfilter.disable_ip_forward()
            assert fake.read_text() == "0"

    def test_add_iptables_redirect(self):
        from netrecon.engines import netfilter
        netfilter._ADDED_RULES.clear()
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            ok = netfilter.add_iptables_redirect(80, 8080)
        assert ok is True
        assert ("80", "8080") in netfilter._ADDED_RULES

    def test_flush_removes_rules(self):
        from netrecon.engines import netfilter
        netfilter._ADDED_RULES.clear()
        netfilter._ADDED_RULES.append(("80", "8080"))
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            netfilter.flush_iptables_nat()
        assert len(netfilter._ADDED_RULES) == 0


# ─────────────────────────────────────────────────────────────────────────────
# HTTPInterceptor
# ─────────────────────────────────────────────────────────────────────────────

class TestHTTPInterceptor:
    def test_stores_basic_flow(self, tmp_path):
        from netrecon.interceptors.http_interceptor import HTTPInterceptor
        h = HTTPInterceptor(session_dir=str(tmp_path))
        h.process_request_data("10.0.0.5", "GET", "http://example.com/", {}, "")
        assert h.flow_count() == 1

    def test_extracts_basic_auth(self, tmp_path):
        import base64
        from netrecon.interceptors.http_interceptor import HTTPInterceptor
        creds = base64.b64encode(b"admin:s3cr3t").decode()
        h = HTTPInterceptor(session_dir=str(tmp_path))
        h.process_request_data(
            "10.0.0.5", "GET", "http://api.example.com/",
            {"Authorization": f"Basic {creds}", "host": "api.example.com"},
            "",
        )
        assert h.cred_count() == 1
        assert h.get_credentials()[0]["user"] == "admin"
        assert h.get_credentials()[0]["pass"] == "s3cr3t"

    def test_extracts_form_post(self, tmp_path):
        from netrecon.interceptors.http_interceptor import HTTPInterceptor
        h = HTTPInterceptor(session_dir=str(tmp_path))
        h.process_request_data(
            "10.0.0.5", "POST", "http://login.example.com/",
            {"host": "login.example.com"}, "username=bob&password=hunter2",
        )
        assert h.cred_count() == 1
        c = h.get_credentials()[0]
        assert c["user"] == "bob"
        assert c["pass"] == "hunter2"

    def test_persists_to_disk(self, tmp_path):
        import json
        from netrecon.interceptors.http_interceptor import HTTPInterceptor
        h = HTTPInterceptor(session_dir=str(tmp_path))
        h.process_request_data("10.0.0.5", "GET", "http://x.com/", {}, "")
        saved = json.loads((tmp_path / "http_flows.json").read_text())
        assert len(saved) == 1

    def test_bearer_token_extracted(self, tmp_path):
        from netrecon.interceptors.http_interceptor import HTTPInterceptor
        h = HTTPInterceptor(session_dir=str(tmp_path))
        h.process_request_data(
            "10.0.0.5", "GET", "http://api.example.com/v1/data",
            {"Authorization": "Bearer eyJhbGciOi...", "host": "api.example.com"},
            "",
        )
        assert h.cred_count() == 1
        assert h.get_credentials()[0]["type"] == "Bearer"


# ─────────────────────────────────────────────────────────────────────────────
# SSLStripper
# ─────────────────────────────────────────────────────────────────────────────

class TestSSLStripper:
    def test_strips_hsts_header(self):
        from netrecon.modules.ssl_stripper import strip_ssl_headers
        headers = {"Strict-Transport-Security": "max-age=31536000"}
        result  = strip_ssl_headers(headers)
        assert "Strict-Transport-Security" not in result

    def test_rewrites_location_header(self):
        from netrecon.modules.ssl_stripper import strip_ssl_headers
        headers = {"Location": "https://example.com/secure"}
        result  = strip_ssl_headers(headers)
        assert result["Location"] == "http://example.com/secure"

    def test_rewrites_href_in_body(self):
        from netrecon.modules.ssl_stripper import strip_ssl_body
        html   = '<a href="https://example.com">link</a>'
        result = strip_ssl_body(html)
        assert 'href="http://example.com"' in result

    def test_detects_hsts_domain(self):
        from netrecon.modules import ssl_stripper
        ssl_stripper._HSTS_DOMAINS.clear()
        from netrecon.modules.ssl_stripper import detect_hsts, is_hsts_protected
        detect_hsts("bank.com", {"Strict-Transport-Security": "max-age=31536000"})
        assert is_hsts_protected("bank.com")

    def test_non_hsts_not_flagged(self):
        from netrecon.modules.ssl_stripper import is_hsts_protected
        assert not is_hsts_protected("not-hsts-example.com")
