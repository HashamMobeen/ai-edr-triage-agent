"""Decision events for other systems, and a mock receiver for demos.

Sending an event is a notification only. It is what a SOAR or ticketing integration would
consume; this project never acts on it.
"""

from __future__ import annotations

import logging
from collections import deque
from datetime import UTC, datetime

import httpx

log = logging.getLogger(__name__)


def decision_event(decision: dict, action, alert, triage) -> dict:
    return {
        "type": "triage.decision",
        "sent_at": datetime.now(UTC).replace(microsecond=0).isoformat(),
        "executed": False,
        "decision": decision["decision"],
        "analyst_note": decision["analyst_note"],
        "action": {"id": action.id, "type": action.action.value, "target": action.target},
        "alert": {
            "id": alert.id,
            "host": alert.host,
            "event_type": alert.event_type.value,
            "process_name": alert.process_name,
        },
        "verdict": None
        if triage is None
        else {
            "severity": triage.severity.value,
            "confidence": triage.confidence,
            "techniques": [t.id for t in triage.techniques],
            "model": f"{triage.provider}/{triage.model_name}",
        },
    }


def send(url: str, event: dict, deliveries: deque, timeout: float = 5.0) -> None:
    """POST one event. Failures are logged and recorded, never raised."""
    record = {"at": event["sent_at"], "action_id": event["action"]["id"], "url": url}
    try:
        resp = httpx.post(url, json=event, timeout=timeout)
        record["status"] = resp.status_code
    except httpx.HTTPError as exc:
        record["status"] = None
        record["error"] = exc.__class__.__name__
        log.warning("webhook delivery to %s failed: %s", url, exc)
    deliveries.appendleft(record)
