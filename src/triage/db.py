"""SQLite storage. Decisions are append-only: there is no update or delete for them."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path

from triage.models import (
    SEVERITY_ORDER,
    ActionStatus,
    Alert,
    Decision,
    ProposedAction,
    ProposedActionDraft,
    Technique,
    TriageResult,
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    host TEXT NOT NULL,
    user TEXT,
    source TEXT NOT NULL,
    event_type TEXT NOT NULL,
    process_name TEXT,
    parent_process TEXT,
    command_line TEXT,
    file_path TEXT,
    remote_ip TEXT,
    remote_port INTEGER,
    raw_score REAL,
    scenario_id TEXT,
    external_id TEXT,
    label_severity TEXT,
    label_technique TEXT,
    UNIQUE (source, external_id)
);

CREATE TABLE IF NOT EXISTS triage_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL REFERENCES alerts (id),
    severity TEXT NOT NULL,
    severity_rank INTEGER NOT NULL,
    confidence REAL NOT NULL,
    summary TEXT NOT NULL,
    techniques TEXT NOT NULL,
    evidence TEXT NOT NULL,
    recommended_actions TEXT NOT NULL,
    status TEXT NOT NULL,
    notes TEXT NOT NULL,
    model_name TEXT NOT NULL,
    provider TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS proposed_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL REFERENCES alerts (id),
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    rationale TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    action_id INTEGER NOT NULL REFERENCES proposed_actions (id),
    decision TEXT NOT NULL,
    analyst_note TEXT NOT NULL,
    decided_at TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS decisions_no_update BEFORE UPDATE ON decisions
BEGIN SELECT RAISE(ABORT, 'decisions are append-only'); END;

CREATE TRIGGER IF NOT EXISTS decisions_no_delete BEFORE DELETE ON decisions
BEGIN SELECT RAISE(ABORT, 'decisions are append-only'); END;

CREATE INDEX IF NOT EXISTS idx_results_alert ON triage_results (alert_id);
CREATE INDEX IF NOT EXISTS idx_actions_alert ON proposed_actions (alert_id);
CREATE INDEX IF NOT EXISTS idx_actions_status ON proposed_actions (status);
"""

ALERT_COLUMNS = [
    "timestamp", "host", "user", "source", "event_type", "process_name", "parent_process",
    "command_line", "file_path", "remote_ip", "remote_port", "raw_score", "scenario_id",
    "external_id", "label_severity", "label_technique",
]  # fmt: skip


class ActionAlreadyDecided(Exception):
    pass


class NotFound(Exception):
    pass


def _iso(value: datetime) -> str:
    return value.isoformat()


class Database:
    def __init__(self, path: str | Path = ":memory:") -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._lock = threading.RLock()
        self.create_tables()

    def create_tables(self) -> None:
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def table_names(self) -> list[str]:
        rows = self._conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
        ).fetchall()
        return [r["name"] for r in rows if not r["name"].startswith("sqlite_")]

    def close(self) -> None:
        self._conn.close()

    # Alerts ---------------------------------------------------------------

    def insert_alert(self, alert: Alert) -> int:
        """Insert one alert. Returns the existing id if (source, external_id) is already stored."""
        data = alert.model_dump(mode="json")
        values = [data[c] for c in ALERT_COLUMNS]
        with self._lock:
            if alert.external_id:
                row = self._conn.execute(
                    "SELECT id FROM alerts WHERE source = ? AND external_id = ?",
                    (data["source"], alert.external_id),
                ).fetchone()
                if row:
                    return int(row["id"])
            cur = self._conn.execute(
                f"INSERT INTO alerts ({', '.join(ALERT_COLUMNS)}) "
                f"VALUES ({', '.join('?' for _ in ALERT_COLUMNS)})",
                values,
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def insert_alerts(self, alerts: Iterable[Alert]) -> list[int]:
        return [self.insert_alert(a) for a in alerts]

    def get_alert(self, alert_id: int) -> Alert:
        row = self._conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if row is None:
            raise NotFound(f"alert {alert_id} not found")
        return Alert.model_validate(dict(row))

    def list_alerts(
        self,
        *,
        severity: str | None = None,
        status: str | None = None,
        source: str | None = None,
        limit: int = 500,
    ) -> list[tuple[Alert, TriageResult | None]]:
        """Alerts with their latest triage result, most severe first, untriaged last."""
        query = """
            SELECT a.*, t.id AS t_id
            FROM alerts a
            LEFT JOIN triage_results t ON t.id = (
                SELECT id FROM triage_results WHERE alert_id = a.id ORDER BY id DESC LIMIT 1
            )
            WHERE 1 = 1
        """
        params: list = []
        if source:
            query += " AND a.source = ?"
            params.append(source)
        if severity:
            query += " AND t.severity = ?"
            params.append(severity)
        if status == "untriaged":
            query += " AND t.id IS NULL"
        elif status:
            query += " AND t.status = ?"
            params.append(status)
        query += """
            ORDER BY t.id IS NULL, t.severity_rank DESC, t.confidence DESC, a.timestamp DESC
            LIMIT ?
        """
        params.append(limit)
        rows = self._conn.execute(query, params).fetchall()
        out = []
        for row in rows:
            data = dict(row)
            t_id = data.pop("t_id")
            result = self.get_triage_result(t_id) if t_id else None
            out.append((Alert.model_validate(data), result))
        return out

    def alerts_on_host(self, host: str, start: datetime, end: datetime) -> list[Alert]:
        rows = self._conn.execute(
            "SELECT * FROM alerts WHERE host = ? ORDER BY timestamp", (host,)
        ).fetchall()
        alerts = [Alert.model_validate(dict(r)) for r in rows]
        return [a for a in alerts if start <= a.timestamp <= end]

    def untriaged_alert_ids(self) -> list[int]:
        rows = self._conn.execute(
            "SELECT id FROM alerts WHERE id NOT IN (SELECT alert_id FROM triage_results) "
            "ORDER BY id"
        ).fetchall()
        return [r["id"] for r in rows]

    def stale_alert_ids(self, provider: str, model: str) -> list[int]:
        """Alerts whose latest verdict came from a different provider or model."""
        rows = self._conn.execute(
            """SELECT t.alert_id FROM triage_results t
               WHERE t.id = (SELECT MAX(id) FROM triage_results WHERE alert_id = t.alert_id)
                 AND (t.provider != ? OR t.model_name != ?)
               ORDER BY t.alert_id""",
            (provider, model),
        ).fetchall()
        return [r["alert_id"] for r in rows]

    def count_alerts(self) -> int:
        return self._conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]

    # Triage results -------------------------------------------------------

    def save_triage_result(self, result: TriageResult) -> TriageResult:
        """Store a result and create one pending action per recommendation.

        Re-triage replaces pending actions for the alert; decided ones are kept.
        """
        with self._lock:
            cur = self._conn.execute(
                """INSERT INTO triage_results (alert_id, severity, severity_rank, confidence,
                   summary, techniques, evidence, recommended_actions, status, notes,
                   model_name, provider, latency_ms, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    result.alert_id,
                    result.severity.value,
                    SEVERITY_ORDER.index(result.severity),
                    result.confidence,
                    result.summary,
                    json.dumps([t.model_dump() for t in result.techniques]),
                    json.dumps(result.evidence),
                    json.dumps([a.model_dump(mode="json") for a in result.recommended_actions]),
                    result.status.value,
                    json.dumps(result.notes),
                    result.model_name,
                    result.provider,
                    result.latency_ms,
                    _iso(result.created_at),
                ),
            )
            self._conn.execute(
                "DELETE FROM proposed_actions WHERE alert_id = ? AND status = 'pending'",
                (result.alert_id,),
            )
            for draft in result.recommended_actions:
                self._conn.execute(
                    """INSERT INTO proposed_actions (alert_id, action, target, rationale,
                       status, created_at) VALUES (?, ?, ?, ?, 'pending', ?)""",
                    (
                        result.alert_id,
                        draft.action.value,
                        draft.target,
                        draft.rationale,
                        _iso(result.created_at),
                    ),
                )
            self._conn.commit()
            return result.model_copy(update={"id": int(cur.lastrowid)})

    def get_triage_result(self, result_id: int) -> TriageResult:
        row = self._conn.execute(
            "SELECT * FROM triage_results WHERE id = ?", (result_id,)
        ).fetchone()
        if row is None:
            raise NotFound(f"triage result {result_id} not found")
        return self._row_to_result(row)

    def latest_triage_result(self, alert_id: int) -> TriageResult | None:
        row = self._conn.execute(
            "SELECT * FROM triage_results WHERE alert_id = ? ORDER BY id DESC LIMIT 1",
            (alert_id,),
        ).fetchone()
        return self._row_to_result(row) if row else None

    @staticmethod
    def _row_to_result(row: sqlite3.Row) -> TriageResult:
        data = dict(row)
        data.pop("severity_rank", None)
        data["techniques"] = [Technique(**t) for t in json.loads(data["techniques"])]
        data["evidence"] = json.loads(data["evidence"])
        data["recommended_actions"] = [
            ProposedActionDraft(**a) for a in json.loads(data["recommended_actions"])
        ]
        data["notes"] = json.loads(data["notes"])
        return TriageResult.model_validate(data)

    # Actions and decisions -----------------------------------------------

    def list_actions(
        self, *, status: str | None = None, alert_id: int | None = None
    ) -> list[ProposedAction]:
        query = "SELECT * FROM proposed_actions WHERE 1 = 1"
        params: list = []
        if status:
            query += " AND status = ?"
            params.append(status)
        if alert_id is not None:
            query += " AND alert_id = ?"
            params.append(alert_id)
        query += " ORDER BY id"
        rows = self._conn.execute(query, params).fetchall()
        return [ProposedAction.model_validate(dict(r)) for r in rows]

    def get_action(self, action_id: int) -> ProposedAction:
        row = self._conn.execute(
            "SELECT * FROM proposed_actions WHERE id = ?", (action_id,)
        ).fetchone()
        if row is None:
            raise NotFound(f"action {action_id} not found")
        return ProposedAction.model_validate(dict(row))

    def decide(self, action_id: int, decision: ActionStatus, note: str = "") -> Decision:
        """Record an analyst decision. This only writes rows; nothing is executed."""
        record = Decision(action_id=action_id, decision=decision, analyst_note=note.strip())
        with self._lock:
            action = self.get_action(action_id)
            if action.status != ActionStatus.pending:
                raise ActionAlreadyDecided(f"action {action_id} is already {action.status}")
            self._conn.execute(
                "UPDATE proposed_actions SET status = ? WHERE id = ?",
                (decision.value, action_id),
            )
            cur = self._conn.execute(
                "INSERT INTO decisions (action_id, decision, analyst_note, decided_at) "
                "VALUES (?, ?, ?, ?)",
                (action_id, decision.value, record.analyst_note, _iso(record.decided_at)),
            )
            self._conn.commit()
        return record.model_copy(update={"id": int(cur.lastrowid)})

    def audit_log(self, limit: int = 500) -> list[dict]:
        rows = self._conn.execute(
            """SELECT d.id, d.action_id, d.decision, d.analyst_note, d.decided_at,
                      p.action, p.target, p.alert_id, a.host
               FROM decisions d
               JOIN proposed_actions p ON p.id = d.action_id
               JOIN alerts a ON a.id = p.alert_id
               ORDER BY d.id DESC LIMIT ?""",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]
