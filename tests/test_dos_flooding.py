from __future__ import annotations

from unittest.mock import patch


def test_syn_flood_packet_crafting_flags_and_random_src():
    from scapy.all import IP, TCP
    from netrecon.core.stress_engine import build_syn_packet

    pkt = build_syn_packet("10.0.0.5", 80)

    assert pkt[IP].dst == "10.0.0.5"
    assert pkt[TCP].dport == 80
    assert pkt[TCP].flags == "S"
    assert pkt[IP].src != "10.0.0.5"


def test_dhcp_starvation_packet_structure():
    from scapy.all import BOOTP, DHCP, Ether, IP, UDP
    from netrecon.modules.dhcp_starver import DHCPStarver

    sent = []
    with patch("scapy.all.sendp", side_effect=lambda pkt, **_: sent.append(pkt)), \
         patch("scapy.all.RandMAC", return_value="AA:00:00:00:00:01"):
        starver = DHCPStarver(interface="eth0", count=1, rate=1000)
        starver._running = True
        starver._loop()

    pkt = sent[0]
    assert pkt[Ether].dst == "ff:ff:ff:ff:ff:ff"
    assert pkt[IP].src == "0.0.0.0"
    assert pkt[IP].dst == "255.255.255.255"
    assert pkt[UDP].sport == 68
    assert pkt[UDP].dport == 67
    assert pkt.haslayer(BOOTP)
    assert ("message-type", "discover") in pkt[DHCP].options


def test_arp_storm_packet_count_and_random_sources():
    from scapy.all import ARP, Ether
    from netrecon.core.stress_engine import build_arp_storm_packets

    packets = build_arp_storm_packets("192.168.1.0/30", count=10, cam_overflow=True)

    assert len(packets) == 2
    assert all(pkt.haslayer(ARP) for pkt in packets)
    assert all(pkt[Ether].dst == "ff:ff:ff:ff:ff:ff" for pkt in packets)
    assert packets[0][Ether].src != packets[1][Ether].src


def test_deauth_reason_code_injection():
    from scapy.all import Dot11, Dot11Deauth
    from netrecon.core.stress_engine import build_deauth_frame

    pkt = build_deauth_frame("AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66", 4)

    assert pkt[Dot11].addr1 == "11:22:33:44:55:66"
    assert pkt[Dot11].addr2 == "AA:BB:CC:DD:EE:FF"
    assert pkt[Dot11Deauth].reason == 4


def test_live_display_updates_without_crash():
    from netrecon.core.stress_engine import live_stress_display

    calls = {"n": 0}

    def attacker():
        calls["n"] += 1
        return 1, 64

    with patch("netrecon.core.stress_engine.Live") as live_cls:
        live_cls.return_value.__enter__.return_value.update.return_value = None
        metrics = live_stress_display(attacker, "mock", "127.0.0.1", duration=0)

    assert metrics.sent == 0
    assert calls["n"] == 0
