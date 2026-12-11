"""Settings loaded from environment variables (and an optional .env file)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _load_dotenv(path: Path) -> None:
    """Load KEY=VALUE lines from a .env file without overriding real environment variables."""
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def _float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError as exc:
        raise ValueError(f"{name} must be a number") from exc


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc


@dataclass(frozen=True)
class Settings:
    llm_provider: str = "ollama"
    llm_model: str = "qwen2.5:7b-instruct"
    llm_base_url: str = "http://localhost:11434"
    llm_api_key: str = field(default="", repr=False)
    llm_timeout: float = 120.0
    llm_temperature: float = 0.1
    database_path: str = "data/triage.db"
    confidence_threshold: float = 0.5
    max_field_chars: int = 500
    log_level: str = "INFO"
    # When set, triage runs, decisions and data loading need this key (header or login).
    app_api_key: str = field(default="", repr=False)
    # When set, every analyst decision is also POSTed here as a JSON event.
    webhook_url: str = ""
    # Public demo: load the synthetic demo set and saved verdicts into an empty database.
    demo_mode: bool = False

    @property
    def auth_enabled(self) -> bool:
        return bool(self.app_api_key)

    @classmethod
    def from_env(cls, dotenv: str | Path | None = ".env") -> Settings:
        if dotenv:
            _load_dotenv(Path(dotenv))
        env = os.environ.get
        return cls(
            llm_provider=env("LLM_PROVIDER", cls.llm_provider).strip().lower(),
            llm_model=env("LLM_MODEL", cls.llm_model).strip(),
            llm_base_url=env("LLM_BASE_URL", cls.llm_base_url).strip().rstrip("/"),
            llm_api_key=env("LLM_API_KEY", ""),
            llm_timeout=_float("LLM_TIMEOUT", cls.llm_timeout),
            llm_temperature=_float("LLM_TEMPERATURE", cls.llm_temperature),
            database_path=env("DATABASE_PATH", cls.database_path),
            confidence_threshold=_float("CONFIDENCE_THRESHOLD", cls.confidence_threshold),
            max_field_chars=_int("MAX_FIELD_CHARS", cls.max_field_chars),
            log_level=env("LOG_LEVEL", cls.log_level).upper(),
            app_api_key=env("APP_API_KEY", ""),
            webhook_url=env("WEBHOOK_URL", "").strip(),
            demo_mode=env("DEMO_MODE", "").strip().lower() in ("1", "true", "yes", "on"),
        )


def get_settings() -> Settings:
    return Settings.from_env()
