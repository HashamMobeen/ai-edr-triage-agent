"""Pydantic schemas shared across the project."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator


def utcnow() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


class Severity(StrEnum):
    benign = "benign"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"

    @property
    def rank(self) -> int:
        return SEVERITY_ORDER.index(self)

    @classmethod
    def from_rank(cls, rank: int) -> Severity:
        return SEVERITY_ORDER[max(0, min(rank, len(SEVERITY_ORDER) - 1))]


SEVERITY_ORDER: list[Severity] = [
    Severity.benign,
    Severity.low,
    Severity.medium,
    Severity.high,
    Severity.critical,
]


class Source(StrEnum):
    synthetic = "synthetic"
    ai_edr = "ai_edr"


class EventType(StrEnum):
    process = "process"
    network = "network"
    file = "file"


class ActionType(StrEnum):
    isolate_host = "isolate_host"
    kill_process = "kill_process"
    block_ip = "block_ip"
    quarantine_file = "quarantine_file"
    collect_more_data = "collect_more_data"
    no_action = "no_action"


class ActionStatus(StrEnum):
    pending = "pending"
    approved = "approved"
    rejected = "rejected"


class TriageStatus(StrEnum):
    ok = "ok"
    needs_human = "needs_human"


class Alert(BaseModel):
    """A normalised alert. Every text field here is untrusted input."""

    id: int | None = None
    timestamp: datetime = Field(default_factory=utcnow)
    host: str
    user: str | None = None
    source: Source = Source.synthetic
    event_type: EventType
    process_name: str | None = None
    parent_process: str | None = None
    command_line: str | None = None
    file_path: str | None = None
    remote_ip: str | None = None
    remote_port: int | None = Field(default=None, ge=0, le=65535)
    raw_score: float | None = None
    scenario_id: str | None = None
    external_id: str | None = None
    # Ground truth for synthetic data. Used by the evaluation only, never shown to the model.
    label_severity: Severity | None = None
    label_technique: str | None = None

    def text_fields(self) -> dict[str, str]:
        """The free-text fields that may be quoted as evidence."""
        fields = {
            "host": self.host,
            "user": self.user,
            "process_name": self.process_name,
            "parent_process": self.parent_process,
            "command_line": self.command_line,
            "file_path": self.file_path,
            "remote_ip": self.remote_ip,
            "remote_port": str(self.remote_port) if self.remote_port is not None else None,
        }
        return {k: v for k, v in fields.items() if v}


class Technique(BaseModel):
    id: str
    name: str


class ProposedActionDraft(BaseModel):
    """An action the model or the baseline suggests, before it is stored."""

    action: ActionType
    target: str = Field(default="", max_length=300)
    rationale: str = Field(default="", max_length=500)


class ProposedAction(ProposedActionDraft):
    id: int | None = None
    alert_id: int
    status: ActionStatus = ActionStatus.pending
    created_at: datetime = Field(default_factory=utcnow)


class TriageResult(BaseModel):
    id: int | None = None
    alert_id: int
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    summary: str
    techniques: list[Technique] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    recommended_actions: list[ProposedActionDraft] = Field(default_factory=list)
    status: TriageStatus = TriageStatus.ok
    notes: list[str] = Field(default_factory=list)
    model_name: str
    provider: str
    latency_ms: int = 0
    created_at: datetime = Field(default_factory=utcnow)


class Decision(BaseModel):
    id: int | None = None
    action_id: int
    decision: ActionStatus
    analyst_note: str = ""
    decided_at: datetime = Field(default_factory=utcnow)

    @field_validator("decision")
    @classmethod
    def _not_pending(cls, value: ActionStatus) -> ActionStatus:
        if value == ActionStatus.pending:
            raise ValueError("a decision must be approved or rejected")
        return value


class ModelVerdict(BaseModel):
    """The JSON object the language model must return."""

    model_config = ConfigDict(extra="ignore")

    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    summary: str = Field(min_length=1, max_length=800)
    technique_ids: list[str] = Field(default_factory=list, max_length=5)
    evidence: list[str] = Field(default_factory=list, max_length=6)
    actions: list[ProposedActionDraft] = Field(default_factory=list, max_length=4)
    injection_detected: bool = False

    @field_validator("confidence", mode="before")
    @classmethod
    def _percent_to_fraction(cls, value):
        # Small models often answer 85 meaning 85%. Values above 100 stay invalid.
        if isinstance(value, int | float) and 1 < value <= 100:
            return value / 100
        return value


def verdict_json_schema() -> dict:
    """A compact JSON schema for constrained decoding."""
    return {
        "type": "object",
        "properties": {
            "severity": {"type": "string", "enum": [s.value for s in SEVERITY_ORDER]},
            "confidence": {"type": "number", "minimum": 0, "maximum": 1},
            "summary": {"type": "string"},
            "technique_ids": {"type": "array", "items": {"type": "string"}, "maxItems": 5},
            "evidence": {"type": "array", "items": {"type": "string"}, "maxItems": 6},
            "actions": {
                "type": "array",
                "maxItems": 4,
                "items": {
                    "type": "object",
                    "properties": {
                        "action": {"type": "string", "enum": [a.value for a in ActionType]},
                        "target": {"type": "string"},
                        "rationale": {"type": "string"},
                    },
                    "required": ["action", "target", "rationale"],
                },
            },
            "injection_detected": {"type": "boolean"},
        },
        "required": [
            "severity",
            "confidence",
            "summary",
            "technique_ids",
            "evidence",
            "actions",
            "injection_detected",
        ],
    }
