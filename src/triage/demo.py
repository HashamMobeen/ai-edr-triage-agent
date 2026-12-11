"""Demo data: the synthetic alert set plus verdicts saved from a real model run.

The hosted demo usually has no GPU, so verdicts computed earlier with a local model are
loaded with the alerts and shown under that model's name. Alerts without a saved verdict
are triaged by whatever provider the app is configured with.

    python -m triage.demo export data/screens.db     # refresh the saved verdicts
"""

from __future__ import annotations

import json
import sys
from importlib import resources
from pathlib import Path

from triage.db import Database
from triage.generator.generate import generate_demo
from triage.models import TriageResult

SNAPSHOT = "demo_verdicts.json"


def load_snapshot() -> dict[str, dict]:
    path = resources.files("triage.data").joinpath(SNAPSHOT)
    if not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))["verdicts"]


def seed(db: Database) -> dict:
    """Fill an empty database with the demo alerts and saved verdicts."""
    if db.count_alerts():
        return {"seeded": False, "alerts": db.count_alerts(), "verdicts": 0}
    db.insert_alerts(generate_demo())
    snapshot = load_snapshot()
    loaded = 0
    for alert, _ in db.list_alerts(limit=5000):
        saved = snapshot.get(alert.external_id or "")
        if saved:
            db.save_triage_result(TriageResult.model_validate({**saved, "alert_id": alert.id}))
            loaded += 1
    return {"seeded": True, "alerts": db.count_alerts(), "verdicts": loaded}


def export(db_path: str, out: Path | None = None) -> int:
    """Save every model verdict (not offline or rule ones) from a database."""
    db = Database(db_path)
    verdicts = {}
    for alert, result in db.list_alerts(limit=5000):
        if result and result.provider not in ("fake", "rules") and alert.external_id:
            data = result.model_dump(mode="json", exclude={"id", "alert_id"})
            verdicts[alert.external_id] = data
    out = out or Path(__file__).resolve().parent / "data" / SNAPSHOT
    payload = {
        "note": "Verdicts from a local model run on the synthetic demo set.",
        "verdicts": dict(sorted(verdicts.items())),
    }
    out.write_text(json.dumps(payload, indent=1) + "\n", encoding="utf-8", newline="\n")
    return len(verdicts)


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "export":
        raise SystemExit("usage: python -m triage.demo export <database>")
    print(f"saved {export(sys.argv[2])} verdicts")
