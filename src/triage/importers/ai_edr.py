"""Import events stored by the ai-edr-system project into Alert objects.

ai-edr-system (utils/database.py) keeps raw telemetry in an ``events`` table:
``id, event_type, data (JSON), analysis (JSON), risk_score, risk_level, timestamp``.
Its ``alerts`` table never stores the event it came from (``event_id`` is not written),
so the events table is the only place with process, file and network details. We read
events at or above a risk score, open the file read-only, and never write to it.

    python -m triage.importers.ai_edr path/to/edr_database.db --min-score 30
"""

from __future__ import annotations

import argparse
import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from triage.models import Alert, EventType, Source

EVENT_TYPE_MAP = {
    "process_created": EventType.process,
    "process": EventType.process,
    "network_connection": EventType.network,
    "network": EventType.network,
}

DEFAULT_HOST = "ai-edr-endpoint"


def _event_type(raw: str | None) -> EventType | None:
    if not raw:
        return None
    if raw.startswith("file_"):
        return EventType.file
    return EVENT_TYPE_MAP.get(raw)


def _str(value: Any) -> str | None:
    if value is None or value == "":
        return None
    if isinstance(value, list):
        value = " ".join(str(v) for v in value)
    return str(value)


def _int(value: Any) -> int | None:
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 0 <= port <= 65535 else None


def _timestamp(value: Any) -> datetime:
    if isinstance(value, str):
        try:
            ts = datetime.fromisoformat(value.replace(" ", "T"))
        except ValueError:
            ts = None
        if ts:
            return ts if ts.tzinfo else ts.replace(tzinfo=UTC)
    return datetime.now(UTC)


def row_to_alert(row: sqlite3.Row | dict, host: str = DEFAULT_HOST) -> Alert | None:
    """Map one ``events`` row to an Alert. Returns None for event types we do not handle."""
    row = dict(row)
    event_type = _event_type(row.get("event_type"))
    if event_type is None:
        return None
    try:
        data = json.loads(row.get("data") or "{}")
    except json.JSONDecodeError:
        data = {}
    if not isinstance(data, dict):
        data = {}

    process_name = _str(data.get("name") if event_type == EventType.process else None)
    process_name = process_name or _str(data.get("process_name"))
    file_path = (
        _str(data.get("path") or data.get("exe")) if event_type != EventType.network else None
    )
    return Alert(
        timestamp=_timestamp(row.get("timestamp")),
        host=host,
        user=_str(data.get("username") or data.get("user")),
        source=Source.ai_edr,
        event_type=event_type,
        process_name=process_name
        if event_type != EventType.file
        else _str(data.get("process_name")),
        parent_process=_str(data.get("parent_name") or data.get("parent")),
        command_line=_str(data.get("cmdline") or data.get("command_line")),
        file_path=file_path,
        remote_ip=_str(data.get("remote_ip")),
        remote_port=_int(data.get("remote_port")),
        raw_score=float(row["risk_score"]) if row.get("risk_score") is not None else None,
        external_id=f"event-{row['id']}",
    )


def read_events(
    db_path: str | Path,
    *,
    min_score: float = 30.0,
    limit: int | None = None,
    host: str = DEFAULT_HOST,
) -> list[Alert]:
    path = Path(db_path).resolve()
    if not path.is_file():
        raise FileNotFoundError(path)
    conn = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        query = (
            "SELECT id, event_type, data, risk_score, timestamp FROM events "
            "WHERE COALESCE(risk_score, 0) >= ? ORDER BY id"
        )
        params: list[Any] = [min_score]
        if limit:
            query += " LIMIT ?"
            params.append(limit)
        rows = conn.execute(query, params).fetchall()
    finally:
        conn.close()
    alerts = [row_to_alert(r, host=host) for r in rows]
    return [a for a in alerts if a is not None]


def main(argv: list[str] | None = None) -> None:
    from triage.config import get_settings
    from triage.db import Database

    parser = argparse.ArgumentParser(description="Import ai-edr-system events")
    parser.add_argument("source_db")
    parser.add_argument("--min-score", type=float, default=30.0)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--host", default=DEFAULT_HOST)
    args = parser.parse_args(argv)
    alerts = read_events(args.source_db, min_score=args.min_score, limit=args.limit, host=args.host)
    db = Database(get_settings().database_path)
    db.insert_alerts(alerts)
    print(f"imported {len(alerts)} alerts")


if __name__ == "__main__":
    main()
