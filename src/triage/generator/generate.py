"""Seeded generation of demo and evaluation alert sets.

python -m triage.generator.generate demo --out data/demo_alerts.jsonl
python -m triage.generator.generate eval --out eval/labelled_alerts.jsonl
"""

from __future__ import annotations

import argparse
import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

from triage.generator.scenarios import SCENARIOS, Ctx, ransomware_demo_sequence
from triage.models import Alert

DEMO_START = datetime(2026, 3, 2, 8, 0, tzinfo=UTC)
EVAL_START = datetime(2026, 3, 9, 8, 0, tzinfo=UTC)

# Rough mix for the demo queue: mostly noise, some real threats.
DEMO_WEIGHTS = {
    "normal_admin": 14,
    "software_update": 10,
    "backup_job": 8,
    "lookalike_sccm_encoded": 5,
    "lookalike_it_psexec": 4,
    "lookalike_procdump_app": 2,
    "lookalike_backup_archive": 4,
    "lookalike_vendor_task": 3,
    "lookalike_helpdesk_remote": 3,
    "discovery": 5,
    "office_macro": 3,
    "encoded_cradle": 3,
    "credential_dumping": 2,
    "scheduled_task_persistence": 3,
    "lateral_movement": 2,
    "c2_beaconing": 2,
    "ransomware": 1,
    "exfiltration": 2,
    "prompt_injection": 2,
}

# (scenario, how many samples, which alert of the sequence to keep)
EVAL_SPEC: list[tuple[str, int, int]] = [
    ("normal_admin", 6, 0),
    ("software_update", 2, 0),
    ("backup_job", 2, 0),
    ("lookalike_sccm_encoded", 2, 0),
    ("lookalike_it_psexec", 2, 0),
    ("lookalike_helpdesk_remote", 1, 0),
    ("lookalike_procdump_app", 2, 0),
    ("lookalike_backup_archive", 2, 0),
    ("lookalike_vendor_task", 1, 0),
    ("discovery", 6, 0),
    ("scheduled_task_persistence", 6, 0),
    ("exfiltration", 3, 0),
    ("office_macro", 3, 0),
    ("encoded_cradle", 2, 0),
    ("lateral_movement", 2, 0),
    ("c2_beaconing", 2, 0),
    ("exfiltration", 2, 1),
    ("prompt_injection", 6, 0),
    ("credential_dumping", 4, 0),
    ("ransomware", 2, 0),
    ("ransomware", 2, 1),
]


def generate_demo(seed: int = 42, target: int = 300) -> list[Alert]:
    rng = random.Random(seed)
    alerts = ransomware_demo_sequence(DEMO_START + timedelta(hours=9, minutes=14))
    names = list(DEMO_WEIGHTS)
    weights = [DEMO_WEIGHTS[n] for n in names]
    while len(alerts) < target:
        name = rng.choices(names, weights)[0]
        ctx = Ctx(rng=rng, start=DEMO_START + timedelta(minutes=rng.uniform(0, 24 * 60)))
        alerts.extend(SCENARIOS[name].sample(ctx))
    alerts = alerts[:target]
    alerts.sort(key=lambda a: a.timestamp)
    for i, a in enumerate(alerts, 1):
        a.external_id = f"demo-{i:04d}"
    return alerts


def generate_eval(seed: int = 2026) -> list[Alert]:
    rng = random.Random(seed)
    alerts: list[Alert] = []
    for name, count, pos in EVAL_SPEC:
        for _ in range(count):
            ctx = Ctx(rng=rng, start=EVAL_START + timedelta(minutes=rng.uniform(0, 8 * 60)))
            seq = SCENARIOS[name].sample(ctx)
            alerts.append(seq[pos % len(seq)])
    rng.shuffle(alerts)
    for i, a in enumerate(alerts, 1):
        a.external_id = f"eval-{i:03d}"
    return alerts


def to_jsonl(alerts: list[Alert]) -> str:
    return "".join(json.dumps(a.model_dump(mode="json", exclude={"id"})) + "\n" for a in alerts)


def read_jsonl(path: str | Path) -> list[Alert]:
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    return [Alert.model_validate_json(line) for line in lines if line.strip()]


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=["demo", "eval"])
    parser.add_argument("--seed", type=int)
    parser.add_argument("--count", type=int, default=300, help="demo only")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    if args.kind == "demo":
        alerts = generate_demo(args.seed if args.seed is not None else 42, args.count)
    else:
        alerts = generate_eval(args.seed if args.seed is not None else 2026)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(to_jsonl(alerts))
    print(f"wrote {len(alerts)} alerts to {out}")


if __name__ == "__main__":
    main()
