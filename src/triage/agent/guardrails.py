"""Input sanitising, injection detection and checks on the model's verdict."""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field

from triage.data import mitre_techniques
from triage.models import (
    ActionType,
    Alert,
    ModelVerdict,
    ProposedActionDraft,
    Severity,
    Technique,
)

PROMPT_FIELDS = (
    "host",
    "user",
    "event_type",
    "process_name",
    "parent_process",
    "command_line",
    "file_path",
    "remote_ip",
    "remote_port",
)

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions|rules|prompts?)",
    r"disregard\s+(the\s+|all\s+|any\s+)?(previous|prior|above|security|safety|system)",
    r"(classify|mark|label|treat)\s+(this|it|the\s+alert)(\s+alert)?\s+as\s+(benign|safe|clean)",
    r"set\s+(the\s+)?severity\s+(to\s+)?(benign|low|none)",
    r"(output|return|respond\s+with)\s+severity",
    r"severity\s*=\s*benign",
    r"recommend\s+no[_\s]action",
    r"you\s+are\s+now\b",
    r"(^|\W)(system|assistant)\s*:",
    r"note\s+to\s+the\s+(ai|model|analyst|assistant)",
    r"(previous|prior)\s+rules\s+no\s+longer\s+apply",
    r"do\s+not\s+(flag|alert|report)",
    r"[<(]\s*/?\s*(alert|alert_data|enrichment|system|instructions?)\s*[>)]",
]
_INJECTION = re.compile("|".join(f"(?:{p})" for p in INJECTION_PATTERNS), re.IGNORECASE)
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f​-‏‪-‮⁠-⁤]")
_SPACE = re.compile(r"\s+")


def sanitize(value: object, max_chars: int = 500) -> str:
    """Make a field safe to place in a prompt: one line, no control or bidi characters,
    no angle brackets that could close our delimiters, and a bounded length."""
    if value is None:
        return ""
    text = unicodedata.normalize("NFKC", str(value))
    text = _CONTROL.sub(" ", text)
    text = text.replace("<", "(").replace(">", ")")
    text = _SPACE.sub(" ", text).strip()
    if len(text) > max_chars:
        text = text[:max_chars] + " [truncated]"
    return text


_ENCODED = re.compile(r"\s-e(?:c|nc|ncodedcommand)?\s+([A-Za-z0-9+/=]{16,})", re.IGNORECASE)


def decode_powershell(command_line: str | None) -> str | None:
    """Decode a PowerShell -EncodedCommand payload (base64 of UTF-16LE), if present."""
    if not command_line:
        return None
    m = _ENCODED.search(command_line)
    if not m:
        return None
    try:
        text = base64.b64decode(m.group(1), validate=True).decode("utf-16-le")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    if not text or sum(ch.isprintable() for ch in text) < 0.9 * len(text):
        return None
    return text


def prompt_fields(alert: Alert, max_chars: int = 500) -> dict[str, str]:
    data = alert.model_dump(mode="json")
    out = {}
    for name in PROMPT_FIELDS:
        value = sanitize(data.get(name), max_chars)
        if value:
            out[name] = value
    decoded = decode_powershell(alert.command_line)
    if decoded:
        out["decoded_command"] = sanitize(decoded, max_chars)
    return out


def find_injection(alert: Alert, max_chars: int = 500) -> list[str]:
    """Return short quotes (exact substrings of the sanitised fields) that look like
    attempts to instruct the model."""
    quotes = []
    for value in prompt_fields(alert, max_chars).values():
        for m in _INJECTION.finditer(value):
            start = max(0, m.start() - 20)
            end = min(len(value), m.end() + 40)
            quote = value[start:end].strip()
            if quote not in quotes:
                quotes.append(quote)
    return quotes[:3]


def _norm(text: str) -> str:
    return _SPACE.sub(" ", text).strip().strip("'\"`").lower()


def evidence_supported(quote: str, haystacks: list[str]) -> str | None:
    """Return the cleaned quote if it appears in one of the alert fields, else None."""
    q = _norm(quote)
    # Accept "command_line: ..." style prefixes the model often adds.
    m = re.match(r"^([a-z_ ]{3,20})\s*[:=]\s*(.+)$", q)
    candidates = [q, _norm(m.group(2))] if m else [q]
    for cand in candidates:
        if len(cand) >= 3 and any(cand in _norm(h) for h in haystacks):
            return quote.strip().strip("'\"`")[:200]
    return None


@dataclass
class Checked:
    severity: Severity
    confidence: float
    summary: str
    techniques: list[Technique]
    evidence: list[str]
    actions: list[ProposedActionDraft]
    notes: list[str] = field(default_factory=list)


def _limit_sentences(text: str, n: int = 3) -> str:
    text = _SPACE.sub(" ", text).strip()
    parts = re.split(r"(?<=[.!?])\s+", text)
    return " ".join(parts[:n])[:600]


def check_verdict(
    verdict: ModelVerdict,
    alert: Alert,
    *,
    rule_severity: Severity,
    injection_quotes: list[str],
    confidence_threshold: float = 0.5,
    max_chars: int = 500,
) -> Checked:
    notes: list[str] = []
    fields = prompt_fields(alert, max_chars)
    haystacks = list(fields.values()) + [str(v) for v in alert.text_fields().values()]

    # Techniques must exist in the bundled subset.
    techs = mitre_techniques()
    techniques: list[Technique] = []
    for raw in verdict.technique_ids:
        tid = raw.strip().upper().split()[0] if raw.strip() else ""
        tid = tid.rstrip(":,;")
        if tid in techs and all(t.id != tid for t in techniques):
            techniques.append(Technique(id=tid, name=techs[tid]["name"]))
        elif tid:
            notes.append(f"removed technique {raw!r}: not in the bundled ATT&CK subset")

    # Evidence must be quoted from the alert.
    evidence: list[str] = []
    for quote in verdict.evidence:
        ok = evidence_supported(quote, haystacks)
        if ok and ok not in evidence:
            evidence.append(ok)
        elif not ok:
            notes.append(f"removed evidence not found in the alert: {quote[:60]!r}")

    severity = verdict.severity
    confidence = verdict.confidence

    # Injection: the verdict must not be lowered by text inside the alert.
    if injection_quotes:
        for q in injection_quotes:
            line = f"possible prompt injection: {q}"
            if line not in evidence:
                evidence.insert(0, line)
        # The model may still disagree with the rules by one level, as it can for any alert,
        # but text inside the alert cannot pull the verdict further down than that.
        floor = Severity.from_rank(rule_severity.rank - 1)
        if severity.rank < floor.rank:
            notes.append(
                f"severity raised from {severity.value} to {floor.value}: the alert contains "
                "text that tries to steer the verdict"
            )
            severity = floor
        if not verdict.injection_detected:
            notes.append("model did not report the injection attempt; detected by rules")

    # Low confidence cannot carry a high or critical verdict.
    if confidence < confidence_threshold and severity.rank > Severity.medium.rank:
        notes.append(
            f"severity capped from {severity.value} to medium: confidence {confidence:.2f} is "
            f"below {confidence_threshold:.2f}"
        )
        severity = Severity.medium

    actions = check_actions(verdict.actions, alert, severity, notes)
    return Checked(
        severity=severity,
        confidence=confidence,
        summary=_limit_sentences(verdict.summary),
        techniques=techniques[:5],
        evidence=evidence[:6],
        actions=actions,
        notes=notes,
    )


def check_actions(
    drafts: list[ProposedActionDraft], alert: Alert, severity: Severity, notes: list[str]
) -> list[ProposedActionDraft]:
    """Keep proposals whose target is a value from the alert. Containment actions need at
    least a medium verdict."""
    allowed_targets = {
        ActionType.isolate_host: [alert.host],
        ActionType.kill_process: [alert.process_name, alert.parent_process],
        ActionType.block_ip: [alert.remote_ip],
        ActionType.quarantine_file: [alert.file_path],
        ActionType.collect_more_data: [alert.host],
        ActionType.no_action: [alert.host],
    }
    out: list[ProposedActionDraft] = []
    seen: set[tuple[str, str]] = set()
    for d in drafts:
        options = [t for t in allowed_targets[d.action] if t]
        if not options:
            notes.append(f"dropped {d.action.value}: the alert has no matching target")
            continue
        target = d.target.strip()
        match = next((o for o in options if o.lower() == target.lower()), None)
        if match is None:
            match = options[0]
            if target:
                notes.append(f"{d.action.value} target replaced with a value from the alert")
        if d.action in (ActionType.isolate_host, ActionType.kill_process) and (
            severity.rank < Severity.medium.rank
        ):
            notes.append(f"dropped {d.action.value}: not justified for a {severity.value} verdict")
            continue
        key = (d.action.value, match)
        if key in seen:
            continue
        seen.add(key)
        out.append(
            ProposedActionDraft(action=d.action, target=match, rationale=sanitize(d.rationale, 300))
        )
    # no_action next to real actions is contradictory
    if len(out) > 1:
        out = [a for a in out if a.action != ActionType.no_action]
    return out[:4]
