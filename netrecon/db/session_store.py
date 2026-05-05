"""
SQLite-backed session metadata store.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

from netrecon.db.models import SESSION_TABLE_SQL


class SessionStore:
    def __init__(self, db_path: str = "netrecon/db/netrecon.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path)

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(SESSION_TABLE_SQL)
            conn.commit()

    def upsert(self, session_id: str, attack_type: str, target_ip: str | None,
               target_mac: str | None, interface: str | None, status: str,
               started_at: str, finished_at: str | None, results_json: str,
               output_files_json: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO attack_sessions (
                    session_id, attack_type, target_ip, target_mac, interface, status,
                    started_at, finished_at, results_json, output_files_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    attack_type=excluded.attack_type,
                    target_ip=excluded.target_ip,
                    target_mac=excluded.target_mac,
                    interface=excluded.interface,
                    status=excluded.status,
                    started_at=excluded.started_at,
                    finished_at=excluded.finished_at,
                    results_json=excluded.results_json,
                    output_files_json=excluded.output_files_json
                """,
                (
                    session_id, attack_type, target_ip, target_mac, interface, status,
                    started_at, finished_at, results_json, output_files_json,
                ),
            )
            conn.commit()

    def list_recent(self, limit: int = 10) -> list[tuple]:
        with self._connect() as conn:
            cursor = conn.execute(
                """
                SELECT session_id, attack_type, status, started_at, finished_at
                FROM attack_sessions
                ORDER BY started_at DESC
                LIMIT ?
                """,
                (limit,),
            )
            return cursor.fetchall()
