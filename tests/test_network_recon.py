from __future__ import annotations

import json


def test_os_fingerprint_matching_from_known_tcp_signatures():
    from netrecon.core.scanner import match_os_fingerprint

    win = match_os_fingerprint({"ttl": 128, "window": 65535})
    linux = match_os_fingerprint({"ttl": 64, "window": 29200})

    assert win["os"] == "Windows 10/11"
    assert linux["os"] == "Linux"
    assert win["confidence"] > 0


def test_cve_lookup_from_local_json_cache(tmp_path):
    from netrecon.core.scanner import lookup_cves

    cache = tmp_path / "cves.json"
    cache.write_text(json.dumps([
        {"service": "apache", "version": "2.4.49", "cve": "CVE-X", "cvss": 9.1},
        {"service": "openssh", "version": "8.9", "cve": "CVE-Y", "cvss": 5.0},
    ]))

    results = lookup_cves("apache", "Apache/2.4.49", cache)

    assert len(results) == 1
    assert results[0]["cve"] == "CVE-X"


def test_masscan_json_parsing(tmp_path):
    from netrecon.core.scanner import parse_masscan_json

    out = tmp_path / "masscan.json"
    out.write_text(json.dumps([
        {"ip": "10.0.0.5", "ports": [{"port": 80, "proto": "tcp", "status": "open"}]},
    ]))

    parsed = parse_masscan_json(str(out))

    assert parsed == [{"host": "10.0.0.5", "port": 80, "proto": "tcp", "state": "open"}]


def test_topology_parsing_and_nat_detection():
    from netrecon.core.scanner import _parse_traceroute_output, _is_private_ipv4

    hops = _parse_traceroute_output(" 1  192.168.1.1  1.0 ms\n 2  8.8.8.8  8.0 ms\n")

    assert hops[0]["ip"] == "192.168.1.1"
    assert _is_private_ipv4(hops[0]["ip"]) is True
    assert _is_private_ipv4(hops[1]["ip"]) is False


def test_iot_discovery_labels_known_ports(monkeypatch):
    from netrecon.core import scanner

    monkeypatch.setattr(scanner, "banner_grab", lambda target, ports, timeout=3.0: [
        {"port": 1883, "service": "MQTT", "transport": "tcp", "banner": "MQTT broker detected"},
        {"port": 502, "service": "unknown", "transport": "tcp", "banner": "Modbus"},
    ])

    findings = scanner.iot_discovery("10.0.0.9")

    assert findings[0]["device_hint"] == "MQTT broker"
    assert findings[1]["device_hint"] == "Modbus/ICS controller"
