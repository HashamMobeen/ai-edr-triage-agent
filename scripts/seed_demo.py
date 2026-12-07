"""Load the synthetic demo alerts (about 300, including the 12-alert ransomware story).

By default the alerts are sent to a running app:

    python scripts/seed_demo.py                       # http://localhost:8000
    python scripts/seed_demo.py --triage              # also start batch triage

Or written straight into the SQLite file named by DATABASE_PATH:

    python scripts/seed_demo.py --direct

Only the Python standard library is needed for the default mode, so it runs on a clean
machine next to `docker compose up`.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))


def _post(url: str, payload) -> dict:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--url", default="http://localhost:8000")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--count", type=int, default=300)
    parser.add_argument("--direct", action="store_true", help="write to DATABASE_PATH")
    parser.add_argument("--triage", action="store_true", help="start batch triage afterwards")
    args = parser.parse_args(argv)

    if args.direct:
        from triage.config import get_settings
        from triage.db import Database
        from triage.generator.generate import generate_demo

        settings = get_settings()
        db = Database(settings.database_path)
        db.insert_alerts(generate_demo(args.seed, args.count))
        print(f"{db.count_alerts()} alerts in {settings.database_path}")
        if args.triage:
            from triage.agent.pipeline import TriageAgent
            from triage.llm.factory import build_provider

            results = TriageAgent(build_provider(settings), settings, db).triage_untriaged()
            print(f"triaged {len(results)} alerts")
        return 0

    base = args.url.rstrip("/")
    try:
        out = _post(f"{base}/demo/seed", {"seed": args.seed, "count": args.count})
        print(f"{out['total_alerts']} alerts loaded into {base}")
        if args.triage:
            status = _post(f"{base}/triage/batch", {})
            print(f"batch triage started for {status['total']} alerts; watch {base}/")
    except urllib.error.URLError as exc:
        print(f"cannot reach {base}: {exc}. Is the app running? Or use --direct.")
        return 1
    print(f"open {base}/ in a browser")
    return 0


if __name__ == "__main__":
    sys.exit(main())
