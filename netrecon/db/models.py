"""SQLite model definitions used by the session store."""

SESSION_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS attack_sessions (
    session_id TEXT PRIMARY KEY,
    attack_type TEXT NOT NULL,
    target_ip TEXT,
    target_mac TEXT,
    interface TEXT,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    results_json TEXT NOT NULL,
    output_files_json TEXT NOT NULL
)
"""
