"""Rule-only triage, used as a reference point in the evaluation and as the fallback
severity when the model fails."""

from __future__ import annotations

import time

from triage.agent.enrichment import Enrichment, enrich
from triage.data import mitre_techniques
from triage.models import Alert, Technique, TriageResult, TriageStatus

PROVIDER = "rules"
MODEL = "baseline-v1"


def baseline_confidence(e: Enrichment) -> float:
    strong = sum(1 for f in e.flags if not f.startswith(("parent ", "destination ")))
    return round(min(0.9, 0.4 + 0.1 * strong), 2)


def triage_with_rules(alert: Alert, related: list[Alert] | None = None) -> TriageResult:
    start = time.perf_counter()
    e = enrich(alert, related)
    techs = mitre_techniques()
    flags = "; ".join(e.flags[:4]) or "no suspicious patterns matched"
    summary = f"Rule score {e.rule_score}/100 ({e.rule_severity.value}). Matched: {flags}."
    return TriageResult(
        alert_id=alert.id or 0,
        severity=e.rule_severity,
        confidence=baseline_confidence(e),
        summary=summary,
        techniques=[
            Technique(id=t["id"], name=techs[t["id"]]["name"]) for t in e.candidate_techniques[:3]
        ],
        evidence=[f"possible prompt injection: {q}" for q in e.injection_quotes]
        + e.evidence_hints[:5],
        recommended_actions=e.suggested_actions,
        status=TriageStatus.ok,
        notes=[],
        model_name=MODEL,
        provider=PROVIDER,
        latency_ms=int((time.perf_counter() - start) * 1000),
    )
