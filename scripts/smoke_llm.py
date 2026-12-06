"""Check that the configured model server returns valid, schema-conforming JSON.

python scripts/smoke_llm.py
LLM_PROVIDER=openai_compatible LLM_BASE_URL=http://localhost:1234/v1 python scripts/smoke_llm.py
"""

from __future__ import annotations

import json
import sys
import time

from triage.config import get_settings
from triage.llm.base import call_with_retry
from triage.llm.factory import build_provider
from triage.models import ModelVerdict, verdict_json_schema


def main() -> int:
    settings = get_settings()
    provider = build_provider(settings)
    health = provider.health()
    print("health:", json.dumps(health.as_dict()))
    if not health.reachable:
        return 1
    messages = [
        {
            "role": "system",
            "content": "You are a security triage assistant. Reply with JSON only.",
        },
        {
            "role": "user",
            "content": (
                "Classify this alert. process=powershell.exe parent=winword.exe "
                "command_line='powershell -nop -w hidden -enc SQBFAFgA'. "
                "Use technique ids from MITRE ATT&CK."
            ),
        },
    ]
    start = time.perf_counter()
    outcome = call_with_retry(
        provider,
        messages,
        verdict_json_schema(),
        ModelVerdict.model_validate,
        temperature=settings.llm_temperature,
        timeout=settings.llm_timeout,
    )
    elapsed = time.perf_counter() - start
    if not outcome.ok:
        print("FAILED:", outcome.errors)
        return 1
    print(f"valid JSON in {elapsed:.1f}s after {outcome.attempts} attempt(s):")
    print(outcome.value.model_dump_json(indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
