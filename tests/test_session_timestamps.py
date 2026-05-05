from datetime import UTC, datetime

from netrecon.core.session import AttackSession


def test_attack_session_timestamps_are_timezone_aware():
    session = AttackSession(session_id="demo", attack_type="test")
    started = datetime.fromisoformat(session.started_at)
    assert started.tzinfo == UTC

    session.finish()
    finished = datetime.fromisoformat(session.finished_at)
    assert finished.tzinfo == UTC
