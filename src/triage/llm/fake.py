"""A provider that returns canned replies. Used by tests and demos without a model server."""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Callable
from typing import Any

from triage.llm.base import Health, InvalidModelOutput, LLMError

Reply = dict | Exception | str | Callable[[list[dict]], Any]


class FakeProvider:
    name = "fake"

    def __init__(self, replies: list[Reply] | Reply | None = None, model: str = "fake-model"):
        self.model = model
        if replies is None:
            replies = []
        self._replies = replies if isinstance(replies, list) else [replies]
        self._sticky = not isinstance(replies, list)
        self.calls: list[list[dict]] = []

    def chat_json(
        self,
        messages: list[dict],
        schema: dict,
        *,
        temperature: float = 0.1,
        timeout: float = 60,
    ) -> dict:
        self.calls.append(copy.deepcopy(messages))
        if not self._replies:
            raise LLMError("fake provider has no replies left")
        reply = self._replies[0] if self._sticky else self._replies.pop(0)
        if callable(reply) and not isinstance(reply, Exception):
            reply = reply(messages)
        if isinstance(reply, Exception):
            raise reply
        if isinstance(reply, str):
            raise InvalidModelOutput("invalid JSON", reply)
        return copy.deepcopy(reply)

    def health(self) -> Health:
        return Health(self.name, self.model, reachable=True, model_available=True)


_ENRICHMENT = re.compile(r"<enrichment>\s*(\{.*?\})\s*</enrichment>", re.DOTALL)


class OfflineProvider:
    """Echoes the deterministic enrichment as a verdict, so the app runs with no model at all.

    Select it with LLM_PROVIDER=fake. It is a stand-in for demos and CI, not a model.
    """

    name = "fake"

    def __init__(self, model: str = "offline-rules") -> None:
        self.model = model

    def chat_json(
        self,
        messages: list[dict],
        schema: dict,
        *,
        temperature: float = 0.1,
        timeout: float = 60,
    ) -> dict:
        text = "\n".join(m["content"] for m in messages if m["role"] == "user")
        match = _ENRICHMENT.search(text)
        if not match:
            raise InvalidModelOutput("no enrichment block in prompt", "")
        info = json.loads(match.group(1))
        return {
            "severity": info.get("rule_severity", "low"),
            "confidence": 0.6,
            "summary": "Offline mode: verdict copied from the rule-based enrichment. "
            + "; ".join(info.get("flags", [])[:3]),
            "technique_ids": [t["id"] for t in info.get("candidate_techniques", [])][:3],
            "evidence": info.get("evidence_hints", [])[:3],
            "actions": info.get("suggested_actions", [])[:3],
            "injection_detected": bool(info.get("injection_suspected")),
        }

    def health(self) -> Health:
        return Health(
            self.name,
            self.model,
            reachable=True,
            model_available=True,
            detail="offline rule echo, no model in use",
        )
