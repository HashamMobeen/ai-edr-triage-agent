"""Provider interface, errors, JSON repair and the single-retry helper."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol, TypeVar, runtime_checkable

T = TypeVar("T")


class LLMError(Exception):
    """Any failure talking to a model."""


class LLMTimeout(LLMError):
    pass


class LLMUnavailable(LLMError):
    pass


class InvalidModelOutput(LLMError):
    def __init__(self, message: str, raw: str = "") -> None:
        super().__init__(message)
        self.raw = raw


@dataclass
class Health:
    provider: str
    model: str
    reachable: bool
    model_available: bool | None = None
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "model": self.model,
            "reachable": self.reachable,
            "model_available": self.model_available,
            "detail": self.detail,
        }


@runtime_checkable
class LLMProvider(Protocol):
    name: str
    model: str

    def chat_json(
        self,
        messages: list[dict],
        schema: dict,
        *,
        temperature: float = 0.1,
        timeout: float = 60,
    ) -> dict: ...

    def health(self) -> Health: ...


_FENCE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE)


def parse_json_object(text: str) -> dict:
    """Parse a JSON object from model text, tolerating code fences and surrounding prose."""
    if not text or not text.strip():
        raise InvalidModelOutput("empty response", text)
    cleaned = _FENCE.sub("", text.strip())
    try:
        value = json.loads(cleaned)
    except json.JSONDecodeError:
        start, end = cleaned.find("{"), cleaned.rfind("}")
        if start == -1 or end <= start:
            raise InvalidModelOutput("no JSON object found", text) from None
        try:
            value = json.loads(cleaned[start : end + 1])
        except json.JSONDecodeError as exc:
            raise InvalidModelOutput(f"invalid JSON: {exc.msg}", text) from None
    if not isinstance(value, dict):
        raise InvalidModelOutput("expected a JSON object", text)
    return value


@dataclass
class CallOutcome:
    value: Any = None
    attempts: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.value is not None


def call_with_retry(
    provider: LLMProvider,
    messages: list[dict],
    schema: dict,
    validate: Callable[[dict], T],
    *,
    temperature: float = 0.1,
    timeout: float = 60,
    retries: int = 1,
) -> CallOutcome:
    """Call the model, validate, and retry once with the error included in the conversation.

    Never raises for model problems: the caller decides what to do with a failed outcome.
    """
    outcome = CallOutcome()
    convo = list(messages)
    for _ in range(retries + 1):
        outcome.attempts += 1
        raw: Any = None
        try:
            raw = provider.chat_json(convo, schema, temperature=temperature, timeout=timeout)
            outcome.value = validate(raw)
            return outcome
        except LLMTimeout as exc:
            outcome.errors.append(f"timeout: {exc}")
        except LLMUnavailable as exc:
            outcome.errors.append(f"unavailable: {exc}")
            return outcome
        except InvalidModelOutput as exc:
            outcome.errors.append(f"invalid output: {exc}")
            convo = [*messages, *_retry_messages(exc.raw, str(exc))]
        except LLMError as exc:
            outcome.errors.append(f"error: {exc}")
        except ValueError as exc:  # pydantic.ValidationError is a ValueError
            message = _short_error(exc)
            outcome.errors.append(f"validation: {message}")
            convo = [*messages, *_retry_messages(json.dumps(raw), message)]
    return outcome


def _retry_messages(previous: str, error: str) -> list[dict]:
    msgs = []
    if previous:
        msgs.append({"role": "assistant", "content": previous[:4000]})
    msgs.append(
        {
            "role": "user",
            "content": (
                "Your previous reply was rejected: "
                f"{error}\nReturn only one JSON object that follows the schema exactly."
            ),
        }
    )
    return msgs


def _short_error(exc: Exception) -> str:
    errors = getattr(exc, "errors", None)
    if callable(errors):
        parts = []
        for err in errors()[:5]:
            loc = ".".join(str(p) for p in err.get("loc", ()))
            parts.append(f"{loc}: {err.get('msg')}")
        return "; ".join(parts)
    return str(exc)[:500]
