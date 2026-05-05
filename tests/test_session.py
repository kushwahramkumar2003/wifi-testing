from __future__ import annotations

from pathlib import Path

from netrecon.core.session import Session


def test_attack_session_persists(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    session = Session()
    attack = session.start_attack_session("adapter_audit", interface="wlan0")
    assert attack.status == "running"
    completed = session.complete_attack_session(results={"ok": True}, output_files=["output/report.json"])
    assert completed is not None
    assert completed.status == "completed"
    assert (tmp_path / "output" / "sessions" / f"{attack.session_id}.json").exists()
