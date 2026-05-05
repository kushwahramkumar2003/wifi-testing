from __future__ import annotations

import json
from pathlib import Path

from netrecon.config_manager import config_manager
from netrecon.utils.reporter import generate_session_report, list_sessions, merge_sessions, record_to_session_summary, save_session_payload


def test_report_generation_from_session(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    config_manager.load()
    session_dir = Path("output/sessions")
    session_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "session_id": "demo-1",
        "attack_type": "adapter_audit",
        "interface": "wlan0",
        "status": "completed",
        "started_at": "2026-05-04T10:00:00",
        "finished_at": "2026-05-04T10:05:00",
        "results": {
            "hosts": [{"ip": "192.168.1.2", "mac": "aa:bb:cc:dd:ee:ff", "vendor": "Test"}],
            "ports": [{"port": 22, "state": "open", "service": "SSH"}],
            "networks": [{"essid": "Lab", "bssid": "11:22:33:44:55:66", "channel": 6, "encryption": "WPA2", "power": "-40"}],
        },
        "output_files": [],
        "events": [{"timestamp": "2026-05-04T10:00:00", "module": "adapter_audit", "action": "session_started", "result": "running"}],
    }
    (session_dir / "demo-1.json").write_text(json.dumps(payload), encoding="utf-8")

    sessions = list_sessions()
    assert sessions[0]["session_id"] == "demo-1"
    summary = record_to_session_summary(sessions[0])
    assert summary["summary"]["host_count"] == 1
    path = generate_session_report(session_id="demo-1", fmt="html")
    assert Path(path).exists()


def test_merge_sessions_combines_results(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    config_manager.load()
    session_dir = Path("output/sessions")
    session_dir.mkdir(parents=True, exist_ok=True)

    first = {
        "session_id": "hosts-1",
        "attack_type": "host_discovery",
        "interface": "wlan0",
        "status": "completed",
        "started_at": "2026-05-04T10:00:00",
        "finished_at": "2026-05-04T10:01:00",
        "results": {"discovered_hosts": [{"ip": "192.168.1.2", "mac": "aa", "vendor": "Test"}]},
        "output_files": [],
        "events": [],
    }
    second = {
        "session_id": "ports-1",
        "attack_type": "port_discovery",
        "interface": "wlan0",
        "status": "completed",
        "started_at": "2026-05-04T10:02:00",
        "finished_at": "2026-05-04T10:03:00",
        "results": {"open_ports": [{"port": 22, "state": "open", "service": "SSH"}]},
        "output_files": [],
        "events": [],
    }
    (session_dir / "hosts-1.json").write_text(json.dumps(first), encoding="utf-8")
    (session_dir / "ports-1.json").write_text(json.dumps(second), encoding="utf-8")

    merged = merge_sessions(["hosts-1", "ports-1"], merged_session_id="assessment-1")
    save_path = save_session_payload(merged)
    assert Path(save_path).exists()
    summary = record_to_session_summary(merged)
    assert summary["summary"]["host_count"] == 1
    assert summary["summary"]["port_count"] == 1
