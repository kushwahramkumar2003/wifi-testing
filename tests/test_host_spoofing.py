from __future__ import annotations

from unittest.mock import patch


def test_dns_spoof_packet_crafting_fields():
    from scapy.all import DNS, DNSQR, IP, UDP
    from netrecon.modules.dns_spoofer import DNSSpoofer

    pkt = (
        IP(src="10.0.0.5", dst="8.8.8.8")
        / UDP(sport=53000, dport=53)
        / DNS(id=1234, qr=0, qd=DNSQR(qname=b"facebook.com."))
    )
    spoofer = DNSSpoofer("eth0", {"facebook.com": "192.168.1.100"}, ttl=60)

    sent = []
    with patch("scapy.all.send", side_effect=lambda pkt, **_: sent.append(pkt)):
        spoofer._inject_response(pkt, b"facebook.com.", "facebook.com", 1, "192.168.1.100", "10.0.0.5")

    assert sent
    response = sent[0]
    assert response[IP].src == "8.8.8.8"
    assert response[IP].dst == "10.0.0.5"
    assert response[UDP].sport == 53
    assert response[UDP].dport == 53000
    assert response[DNS].id == 1234
    assert response[DNS].an.rdata == "192.168.1.100"
    assert response[DNS].an.ttl == 60


def test_dns_wildcard_domain_matching():
    from netrecon.modules.dns_spoofer import DNSSpoofer

    spoofer = DNSSpoofer("eth0", {"*.google.com": "192.168.1.100"})

    assert spoofer._match_rule("accounts.google.com") == "192.168.1.100"
    assert spoofer._match_rule("google.com") == "192.168.1.100"
    assert spoofer._match_rule("example.com") is None


def test_dhcp_starvation_packet_uses_random_mac_each_time():
    from netrecon.modules.dhcp_starver import DHCPStarver

    sent = []

    def fake_sendp(pkt, **_kwargs):
        sent.append(pkt)

    with patch("scapy.all.sendp", side_effect=fake_sendp), \
         patch("scapy.all.RandMAC", side_effect=["AA:00:00:00:00:01", "AA:00:00:00:00:02"]):
        starver = DHCPStarver("eth0", count=2, rate=1000)
        starver._running = True
        starver._loop()

    assert len(sent) == 2
    assert sent[0].src == "AA:00:00:00:00:01"
    assert sent[1].src == "AA:00:00:00:00:02"
    assert sent[0].src != sent[1].src


def test_mdns_detection_from_synthetic_multicast_packet(tmp_path):
    from scapy.all import DNS, DNSQR, IP, UDP
    from netrecon.modules.mdns_poisoner import MDNSPoisoner

    events = []
    poisoner = MDNSPoisoner(
        attacker_ip="192.168.1.10",
        interface="eth0",
        on_query=events.append,
        session_dir=str(tmp_path),
    )
    pkt = (
        IP(src="10.0.0.5", dst="224.0.0.251")
        / UDP(sport=5353, dport=5353)
        / DNS(id=0, qr=0, qd=DNSQR(qname=b"printer.local."))
    )

    with patch("scapy.all.sniff", side_effect=lambda **kw: kw["prn"](pkt)), \
         patch("scapy.all.send"):
        poisoner._running = True
        poisoner._run()

    assert events[0]["protocol"] == "mDNS"
    assert events[0]["name"] == "printer.local"
    assert "printer.local" in (tmp_path / "discovered_names.txt").read_text()


def test_ntlmv2_hash_extraction_format(tmp_path):
    from netrecon.modules.mdns_poisoner import LLMNRPoisoner

    poisoner = LLMNRPoisoner(
        attacker_ip="192.168.1.10",
        interface="eth0",
        session_dir=str(tmp_path),
    )
    entry = poisoner.record_ntlm_hash(
        username="alice",
        domain="LAB",
        challenge="1122334455667788",
        hash_val="aabbcc",
        blob="01010000",
    )

    assert entry["hashcat"] == "alice::LAB:1122334455667788:aabbcc:01010000"
    assert (tmp_path / "ntlmv2_hashes.txt").read_text().strip() == entry["hashcat"]
