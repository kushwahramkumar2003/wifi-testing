from netrecon.core.wifi_manager import analyze_channel_usage


def test_wifi_channel_analysis_tracks_overlap_and_weak_security():
    summary = analyze_channel_usage([
        {"channel": "1", "essid": "Main", "encryption": "WPA2"},
        {"channel": "6", "essid": "", "encryption": "OPN"},
        {"channel": "3", "essid": "Legacy", "encryption": "WEP"},
    ])
    assert summary["channels_24ghz"][1] == 1
    assert summary["channels_24ghz"][6] == 1
    assert summary["overlap_channels"][3] == 1
    assert summary["hidden_networks"] == 1
    assert len(summary["weak_security"]) == 2

