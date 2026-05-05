from netrecon.core.scanner import resolve_nmap_profile, _parse_route_get, _parse_traceroute_output


def test_resolve_nmap_profile_known_and_passthrough():
    assert resolve_nmap_profile("quick") == "-T4 -F"
    assert resolve_nmap_profile("--script default") == "--script default"


def test_parse_route_get_extracts_fields():
    parsed = _parse_route_get("8.8.8.8 via 192.168.1.1 dev wlan0 src 192.168.1.20 uid 1000")
    assert parsed[0]["via"] == "192.168.1.1"
    assert parsed[0]["dev"] == "wlan0"
    assert parsed[0]["src"] == "192.168.1.20"


def test_parse_traceroute_output_extracts_hops():
    parsed = _parse_traceroute_output(
        " 1  192.168.1.1  1.2ms\n 2  10.0.0.1  4.1ms\n 3  8.8.8.8  10.4ms\n"
    )
    assert parsed[0]["ip"] == "192.168.1.1"
    assert parsed[2]["hop"] == 3
