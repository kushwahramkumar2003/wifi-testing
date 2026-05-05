"""
Tests for packet_sniffer, protocol_parsers, and credential_harvester.
All tests are root-free — AsyncSniffer is fully mocked.

Run: pytest tests/test_packet_sniffer.py -v
"""

from __future__ import annotations
import pytest
from unittest.mock import MagicMock, patch


# ── helpers ───────────────────────────────────────────────────────────────────

def _make_raw_pkt(payload: bytes, sport: int = 12345, dport: int = 80,
                  src_ip: str = "10.0.0.1", dst_ip: str = "10.0.0.2"):
    """Build a minimal Scapy Ethernet/IP/TCP/Raw packet for testing."""
    from scapy.all import Ether, IP, TCP, Raw
    return Ether() / IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dport) / Raw(load=payload)


def _make_udp_pkt(payload: bytes, sport: int = 12345, dport: int = 53,
                  src_ip: str = "10.0.0.1", dst_ip: str = "8.8.8.8"):
    from scapy.all import Ether, IP, UDP, Raw
    return Ether() / IP(src=src_ip, dst=dst_ip) / UDP(sport=sport, dport=dport) / Raw(load=payload)


# ─────────────────────────────────────────────────────────────────────────────
# HTTP parser
# ─────────────────────────────────────────────────────────────────────────────

class TestHTTPParser:
    def test_parses_get_request(self):
        from netrecon.modules.protocol_parsers import parse_http
        payload = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/7.0\r\n\r\n"
        pkt = _make_raw_pkt(payload, dport=80)
        r = parse_http(pkt)
        assert r is not None
        assert r["method"] == "GET"
        assert r["path"]   == "/index.html"
        assert r["host"]   == "example.com"

    def test_extracts_basic_auth(self):
        import base64
        from netrecon.modules.protocol_parsers import parse_http
        creds = base64.b64encode(b"admin:secret123").decode()
        payload = (
            f"GET / HTTP/1.1\r\nHost: api.example.com\r\n"
            f"Authorization: Basic {creds}\r\n\r\n"
        ).encode()
        pkt = _make_raw_pkt(payload, dport=80)
        r = parse_http(pkt)
        assert r["cred"] is not None
        assert r["cred"]["user"] == "admin"
        assert r["cred"]["pass"] == "secret123"

    def test_ignores_non_http_port(self):
        from netrecon.modules.protocol_parsers import parse_http
        pkt = _make_raw_pkt(b"GET / HTTP/1.1\r\n\r\n", dport=22)
        assert parse_http(pkt) is None

    def test_post_body_captured(self):
        from netrecon.modules.protocol_parsers import parse_http
        payload = b"POST /login HTTP/1.1\r\nHost: site.com\r\n\r\nusername=admin&password=pw"
        pkt = _make_raw_pkt(payload, dport=80)
        r = parse_http(pkt)
        assert "username=admin" in r["post_data"]


# ─────────────────────────────────────────────────────────────────────────────
# DNS parser
# ─────────────────────────────────────────────────────────────────────────────

class TestDNSParser:
    def test_parses_dns_query(self):
        from scapy.all import Ether, IP, UDP, DNS, DNSQR
        from netrecon.modules.protocol_parsers import parse_dns
        pkt = (Ether() / IP(src="10.0.0.1", dst="8.8.8.8") /
               UDP(sport=12345, dport=53) /
               DNS(rd=1, qd=DNSQR(qname="example.com", qtype="A")))
        r = parse_dns(pkt)
        assert r is not None
        assert "example.com" in r["qname"]
        assert r["is_response"] is False
        assert r["qtype"] == "A"

    def test_returns_none_for_non_dns(self):
        from netrecon.modules.protocol_parsers import parse_dns
        pkt = _make_raw_pkt(b"hello", dport=80)
        assert parse_dns(pkt) is None


# ─────────────────────────────────────────────────────────────────────────────
# FTP parser
# ─────────────────────────────────────────────────────────────────────────────

class TestFTPParser:
    def test_extracts_user(self):
        from netrecon.modules.protocol_parsers import parse_ftp
        pkt = _make_raw_pkt(b"USER administrator\r\n", dport=21)
        r = parse_ftp(pkt)
        assert r is not None
        assert r["command"] == "USER"
        assert r["value"]   == "administrator"

    def test_extracts_pass(self):
        from netrecon.modules.protocol_parsers import parse_ftp
        pkt = _make_raw_pkt(b"PASS hunter2\r\n", dport=21)
        r = parse_ftp(pkt)
        assert r["command"] == "PASS"
        assert r["value"]   == "hunter2"

    def test_ignores_non_ftp_port(self):
        from netrecon.modules.protocol_parsers import parse_ftp
        pkt = _make_raw_pkt(b"USER foo\r\n", dport=8080)
        assert parse_ftp(pkt) is None


# ─────────────────────────────────────────────────────────────────────────────
# ICMP parser
# ─────────────────────────────────────────────────────────────────────────────

class TestICMPParser:
    def test_echo_request(self):
        from scapy.all import Ether, IP, ICMP
        from netrecon.modules.protocol_parsers import parse_icmp
        pkt = Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / ICMP(type=8, code=0)
        r = parse_icmp(pkt)
        assert r is not None
        assert r["type_name"] == "Echo Request"

    def test_returns_none_for_tcp(self):
        from netrecon.modules.protocol_parsers import parse_icmp
        pkt = _make_raw_pkt(b"data", dport=80)
        assert parse_icmp(pkt) is None


# ─────────────────────────────────────────────────────────────────────────────
# Passive OS fingerprint
# ─────────────────────────────────────────────────────────────────────────────

class TestOSFingerprint:
    def _syn(self, ttl: int, window: int):
        from scapy.all import Ether, IP, TCP
        return Ether() / IP(src="1.2.3.4", dst="5.6.7.8", ttl=ttl) / TCP(flags="S", window=window)

    def test_linux_signature(self):
        from netrecon.modules.protocol_parsers import fingerprint_os
        assert fingerprint_os(self._syn(64, 29200)) == "Linux"

    def test_windows_signature(self):
        from netrecon.modules.protocol_parsers import fingerprint_os
        result = fingerprint_os(self._syn(128, 65535))
        assert result is not None and "Windows" in result

    def test_non_syn_returns_none(self):
        from scapy.all import Ether, IP, TCP
        from netrecon.modules.protocol_parsers import fingerprint_os
        pkt = Ether() / IP(ttl=64) / TCP(flags="A", window=29200)
        assert fingerprint_os(pkt) is None


# ─────────────────────────────────────────────────────────────────────────────
# Credential Harvester
# ─────────────────────────────────────────────────────────────────────────────

class TestCredentialHarvester:
    def test_stores_cred(self, tmp_path):
        from netrecon.modules.credential_harvester import CredentialHarvester
        from netrecon.modules.packet_sniffer import ParsedPacket

        h = CredentialHarvester(session_dir=str(tmp_path))
        pp = ParsedPacket(1, "12:00:00", "10.0.0.1", "10.0.0.2",
                          "FTP", 60, "PASS hunter2", None,
                          cred={"user": "bob", "pass": "hunter2"})
        h.handle(pp)
        assert h.count() == 1
        assert h.get_all()[0]["user"] == "bob"

    def test_deduplicates(self, tmp_path):
        from netrecon.modules.credential_harvester import CredentialHarvester
        from netrecon.modules.packet_sniffer import ParsedPacket

        h = CredentialHarvester(session_dir=str(tmp_path))
        pp = ParsedPacket(1, "12:00:00", "10.0.0.1", "10.0.0.2",
                          "FTP", 60, "PASS x", None,
                          cred={"user": "admin", "pass": "pw123"})
        h.handle(pp)
        h.handle(pp)   # duplicate
        assert h.count() == 1

    def test_persists_to_disk(self, tmp_path):
        import json
        from netrecon.modules.credential_harvester import CredentialHarvester
        from netrecon.modules.packet_sniffer import ParsedPacket

        h = CredentialHarvester(session_dir=str(tmp_path))
        pp = ParsedPacket(1, "12:00:01", "10.0.0.1", "10.0.0.2",
                          "HTTP", 200, "GET /", None,
                          cred={"user": "eve", "pass": "letmein"})
        h.handle(pp)

        saved = json.loads((tmp_path / "credentials.json").read_text())
        assert saved[0]["user"] == "eve"


# ─────────────────────────────────────────────────────────────────────────────
# PacketSniffer — core (mocked AsyncSniffer)
# ─────────────────────────────────────────────────────────────────────────────

class TestPacketSnifferCore:
    def test_filter_preset_expanded(self):
        from netrecon.modules.packet_sniffer import PacketSniffer, FILTER_PRESETS
        s = PacketSniffer("eth0", filter_str="web")
        assert s.filter_str == FILTER_PRESETS["web"]

    def test_custom_bpf_preserved(self):
        from netrecon.modules.packet_sniffer import PacketSniffer
        bpf = "host 1.2.3.4 and tcp port 80"
        s = PacketSniffer("eth0", filter_str=bpf)
        assert s.filter_str == bpf

    def test_parse_dispatches_http(self):
        from netrecon.modules.packet_sniffer import PacketSniffer
        import base64

        s = PacketSniffer.__new__(PacketSniffer)
        s._counter = 0

        creds = base64.b64encode(b"user:pass").decode()
        payload = f"GET / HTTP/1.1\r\nHost: x.com\r\nAuthorization: Basic {creds}\r\n\r\n".encode()
        pkt = _make_raw_pkt(payload, dport=80)
        pp = s._parse(pkt)
        assert pp.protocol == "HTTP"
        assert pp.cred is not None
        assert pp.cred["user"] == "user"

    def test_parse_dispatches_ftp(self):
        from netrecon.modules.packet_sniffer import PacketSniffer

        s = PacketSniffer.__new__(PacketSniffer)
        s._counter = 0
        pkt = _make_raw_pkt(b"PASS secret\r\n", dport=21)
        pp = s._parse(pkt)
        assert pp.protocol == "FTP"

    def test_stats_record(self):
        from netrecon.modules.packet_sniffer import PacketSniffer, ParsedPacket, SnifferStats

        stats = SnifferStats()
        pp = ParsedPacket(1, "00:00:00", "1.1.1.1", "2.2.2.2",
                          "DNS", 100, "A → example.com", None)
        stats.record(pp)
        assert stats.total_packets == 1
        assert stats.proto_counts["DNS"] == 1
        assert stats.top_talkers["1.1.1.1"] == 1

    def test_pcap_export_roundtrip(self, tmp_path):
        from netrecon.modules.packet_sniffer import PacketSniffer
        from netrecon.listeners.pcap_writer import save_pcap, load_pcap

        pkts = [_make_raw_pkt(b"hello", dport=80) for _ in range(5)]
        out  = str(tmp_path / "test.pcap")
        n    = save_pcap(pkts, out)
        assert n == 5

        loaded = load_pcap(out)
        assert len(loaded) == 5
