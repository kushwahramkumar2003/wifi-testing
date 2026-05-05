from __future__ import annotations


def test_pmkid_command_construction():
    from netrecon.modules.pmkid_attacker import PMKIDAttacker
    attacker = PMKIDAttacker("wlan0mon", "AA:BB:CC:DD:EE:FF", "/tmp/pmkid")
    cmd = attacker.build_capture_command("/tmp/out.pcapng")
    assert cmd == [
        "hcxdumptool", "-i", "wlan0mon", "-o", "/tmp/out.pcapng",
        "--filterlist_ap=aa:bb:cc:dd:ee:ff", "--enable_status=3",
    ]
    assert attacker.build_extract_command("/tmp/out.pcapng", "/tmp/out.hash") == [
        "hcxpcapngtool", "/tmp/out.pcapng", "-o", "/tmp/out.hash",
    ]


def test_hashcat_output_parsing():
    from netrecon.modules.pmkid_attacker import parse_hashcat_password
    assert parse_hashcat_password("hash:data:supersecret\n") == "supersecret"
    assert parse_hashcat_password("") is None


def test_wps_wash_and_reaver_parsing():
    from netrecon.modules.wps_attacker import parse_reaver_output, parse_wash_output
    wash = "AA:BB:CC:DD:EE:FF  6  -43  1.0  No  Lab AP\n"
    targets = parse_wash_output(wash)
    assert targets[0]["bssid"] == "AA:BB:CC:DD:EE:FF"
    assert targets[0]["pixie_likely"] is True
    parsed = parse_reaver_output("[+] WPS PIN: '12345670'\n[+] WPA PSK: 'pass phrase'\n")
    assert parsed["pin"] == "12345670"
    assert parsed["psk"] == "pass phrase"


def test_probe_request_parsing_from_synthetic_frame():
    from scapy.all import Dot11, Dot11Elt, Dot11ProbeReq, RadioTap
    from netrecon.modules.probe_harvester import parse_probe_request
    pkt = (
        RadioTap()
        / Dot11(type=0, subtype=4, addr2="AA:BB:CC:DD:EE:FF")
        / Dot11ProbeReq()
        / Dot11Elt(ID="SSID", info=b"CorpWiFi")
    )
    event = parse_probe_request(pkt)
    assert event["mac"] == "AA:BB:CC:DD:EE:FF"
    assert event["ssid"] == "CorpWiFi"


def test_beacon_security_scoring_logic():
    from netrecon.modules.beacon_auditor import score_beacon
    audit = score_beacon({
        "bssid": "AA:BB:CC:DD:EE:FF",
        "ssid": "",
        "channel": 6,
        "encryption": "WEP",
        "tkip": False,
        "pmf": False,
        "wps": True,
        "wps_version": "1.0",
    })
    assert audit.score < 30
    assert any("WEP" in f.message for f in audit.findings)
    assert any("WPS 1.0" in f.message for f in audit.findings)
