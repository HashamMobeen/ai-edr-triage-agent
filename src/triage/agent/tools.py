"""Tools the agent uses. They are plain functions; the pipeline calls them itself because
small local models are unreliable at tool calling combined with constrained JSON."""

from __future__ import annotations

from datetime import timedelta

from triage.data import indicators, match_techniques, mitre_techniques
from triage.db import Database
from triage.models import ActionType, Alert, ProposedActionDraft


def lookup_mitre(query: str) -> list[dict]:
    """Look up techniques by exact id (``T1059.001``) or by free-text keywords."""
    techs = mitre_techniques()
    q = query.strip()
    if q.upper() in techs:
        t = techs[q.upper()]
        return [{"id": t["id"], "name": t["name"], "tactics": t["tactics"], "url": t["url"]}]
    out = []
    for tid in match_techniques(q):
        t = techs[tid]
        out.append({"id": t["id"], "name": t["name"], "tactics": t["tactics"], "url": t["url"]})
    return out


def check_indicator(value: str) -> dict:
    """Check an IP, domain or process name against the bundled indicator lists."""
    v = (value or "").strip().lower()
    ind = indicators()
    if v in ind["malicious_ips"]:
        return {"value": value, "verdict": "malicious", "list": "malicious_ips"}
    if v in ind["trusted_ips"]:
        return {"value": value, "verdict": "trusted", "list": "trusted_ips"}
    if v in ind["malicious_domains"]:
        return {"value": value, "verdict": "malicious", "list": "malicious_domains"}
    if v in ind["malicious_process_names"]:
        return {"value": value, "verdict": "malicious", "list": "malicious_process_names"}
    return {"value": value, "verdict": "unknown", "list": None}


def get_process_context(
    db: Database | None, alert: Alert, window_minutes: int = 30, limit: int = 8
) -> dict:
    """Parent/child chain for the alert and other alerts on the same host close in time."""
    tree = [p for p in (alert.parent_process, alert.process_name) if p]
    related: list[Alert] = []
    if db is not None:
        lo = alert.timestamp - timedelta(minutes=window_minutes)
        hi = alert.timestamp + timedelta(minutes=window_minutes)
        for other in db.alerts_on_host(alert.host, lo, hi):
            if other.id != alert.id:
                related.append(other)
        related = sorted(
            related, key=lambda a: abs((a.timestamp - alert.timestamp).total_seconds())
        )
        related = sorted(related[:limit], key=lambda a: a.timestamp)
        # Extend the chain with a grandparent if one of the related alerts spawned our parent.
        for other in related:
            if (
                alert.parent_process
                and other.process_name
                and other.process_name.lower() == alert.parent_process.lower()
                and other.parent_process
            ):
                tree.insert(0, other.parent_process)
                break
    return {"process_tree": tree, "related": related}


def draft_response(action: str, target: str, rationale: str = "") -> ProposedActionDraft:
    """Create a response proposal. This never executes anything; it only returns a draft
    that a human must approve."""
    return ProposedActionDraft(action=ActionType(action), target=target, rationale=rationale)
