"""Build a small synthetic database with the same schema as ai-edr-system's utils/database.py."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

EVENTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    data TEXT NOT NULL,
    analysis TEXT,
    risk_score REAL,
    risk_level TEXT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    processed INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    event_id INTEGER,
    risk_score REAL,
    risk_level TEXT,
    risk_factors TEXT,
    status TEXT DEFAULT 'new',
    notes TEXT,
    assigned_to TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (event_id) REFERENCES events (id)
);
"""

SAMPLE_EVENTS = [
    (
        "process_created",
        {
            "pid": 4321,
            "name": "mimikatz.exe",
            "cmdline": ["mimikatz.exe", "privilege::debug", "sekurlsa::logonpasswords"],
            "parent_name": "cmd.exe",
            "username": "LAB\\test.user",
        },
        {"risk_factors": ["Known suspicious process pattern: mimikatz"]},
        95.0,
        "CRITICAL",
        "2026-01-15T10:00:00",
    ),
    (
        "network_connection",
        {
            "pid": 1234,
            "process_name": "powershell.exe",
            "remote_ip": "203.0.113.45",
            "remote_port": 4444,
            "local_port": 51515,
            "status": "ESTABLISHED",
        },
        {"risk_factors": ["Suspicious port: 4444"]},
        80.0,
        "HIGH",
        "2026-01-15T10:01:00",
    ),
    (
        "file_created",
        {
            "path": "C:\\Users\\Public\\Downloads\\payload.exe",
            "name": "payload.exe",
            "extension": ".exe",
        },
        {"risk_factors": ["Suspicious location: downloads"]},
        60.0,
        "MEDIUM",
        "2026-01-15 10:02:00",
    ),
    (
        "process_created",
        {"pid": 88, "name": "notepad.exe", "cmdline": "notepad.exe", "parent_name": "explorer.exe"},
        {"risk_factors": []},
        5.0,
        "INFO",
        "2026-01-15T10:03:00",
    ),
    ("system_stats", {"cpu": 3}, {}, 50.0, "MEDIUM", "2026-01-15T10:04:00"),
    (
        "network_connection",
        {"process_name": "app.exe", "remote_ip": "10.0.0.5", "remote_port": "not-a-port"},
        {},
        40.0,
        "LOW",
        "bad-timestamp",
    ),
]


def build(path: str | Path) -> Path:
    path = Path(path)
    conn = sqlite3.connect(path)
    conn.executescript(EVENTS_SCHEMA)
    for event_type, data, analysis, score, level, ts in SAMPLE_EVENTS:
        conn.execute(
            "INSERT INTO events (event_type, data, analysis, risk_score, risk_level, timestamp) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (event_type, json.dumps(data), json.dumps(analysis), score, level, ts),
        )
    conn.commit()
    conn.close()
    return path
