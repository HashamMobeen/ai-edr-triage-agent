"""The triage pipeline: enrich, prompt, call the model, validate, apply guardrails, store."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass

from triage.agent.enrichment import enrich
from triage.agent.guardrails import check_verdict
from triage.agent.prompts import build_messages
from triage.agent.tools import get_process_context
from triage.config import Settings
from triage.db import Database
from triage.llm.base import LLMProvider, call_with_retry
from triage.models import (
    Alert,
    ModelVerdict,
    TriageResult,
    TriageStatus,
    verdict_json_schema,
)

log = logging.getLogger(__name__)


@dataclass
class TriageAgent:
    provider: LLMProvider
    settings: Settings
    db: Database | None = None

    def triage(self, alert: Alert, related: list[Alert] | None = None) -> TriageResult:
        """Triage one alert. Never raises for model problems: failures become needs_human."""
        start = time.perf_counter()
        if related is None:
            related = get_process_context(self.db, alert)["related"] if self.db else []
        enrichment = enrich(alert, related)
        messages = build_messages(alert, enrichment, related, self.settings.max_field_chars)
        outcome = call_with_retry(
            self.provider,
            messages,
            verdict_json_schema(),
            ModelVerdict.model_validate,
            temperature=self.settings.llm_temperature,
            timeout=self.settings.llm_timeout,
        )
        latency = int((time.perf_counter() - start) * 1000)
        base = dict(
            alert_id=alert.id or 0,
            model_name=self.provider.model,
            provider=self.provider.name,
            latency_ms=latency,
        )
        if not outcome.ok:
            log.warning("alert %s needs human review: %s", alert.id, outcome.errors)
            return TriageResult(
                **base,
                severity=enrichment.rule_severity,
                confidence=0.0,
                summary=(
                    "The model did not return a valid verdict, so this alert needs a human. "
                    f"Severity shown is the rule baseline ({enrichment.rule_severity.value})."
                ),
                techniques=[],
                evidence=[f"possible prompt injection: {q}" for q in enrichment.injection_quotes],
                recommended_actions=[],
                status=TriageStatus.needs_human,
                notes=[f"attempt {i + 1}: {e}" for i, e in enumerate(outcome.errors)],
            )
        checked = check_verdict(
            outcome.value,
            alert,
            rule_severity=enrichment.rule_severity,
            injection_quotes=enrichment.injection_quotes,
            confidence_threshold=self.settings.confidence_threshold,
            max_chars=self.settings.max_field_chars,
        )
        notes = checked.notes
        if outcome.attempts > 1:
            notes = [f"valid after retry ({outcome.errors[0]})", *notes]
        return TriageResult(
            **base,
            severity=checked.severity,
            confidence=checked.confidence,
            summary=checked.summary,
            techniques=checked.techniques,
            evidence=checked.evidence,
            recommended_actions=checked.actions,
            status=TriageStatus.ok,
            notes=notes,
        )

    def triage_and_store(self, alert_id: int) -> TriageResult:
        if self.db is None:
            raise RuntimeError("no database configured")
        alert = self.db.get_alert(alert_id)
        return self.db.save_triage_result(self.triage(alert))

    def triage_untriaged(self, limit: int | None = None) -> list[TriageResult]:
        if self.db is None:
            raise RuntimeError("no database configured")
        ids = self.db.untriaged_alert_ids()
        if limit:
            ids = ids[:limit]
        return [self.triage_and_store(i) for i in ids]
