"""Build the configured provider. Nothing outside ``triage.llm`` knows which one is active."""

from __future__ import annotations

from triage.config import Settings
from triage.llm.base import LLMProvider

PROVIDERS = ("ollama", "openai_compatible", "anthropic", "fake")


def build_provider(settings: Settings) -> LLMProvider:
    name = settings.llm_provider
    if name == "ollama":
        from triage.llm.ollama import OllamaProvider

        return OllamaProvider(settings.llm_model, settings.llm_base_url)
    if name in ("openai_compatible", "openai"):
        from triage.llm.openai_compat import OpenAICompatibleProvider

        return OpenAICompatibleProvider(
            settings.llm_model, settings.llm_base_url, settings.llm_api_key
        )
    if name == "anthropic":
        from triage.llm.anthropic import API_URL, AnthropicProvider

        base = settings.llm_base_url
        if not base or "11434" in base or "localhost" in base:
            base = API_URL
        return AnthropicProvider(settings.llm_model, settings.llm_api_key, base)
    if name == "fake":
        from triage.llm.fake import OfflineProvider

        return OfflineProvider()
    raise ValueError(f"unknown LLM_PROVIDER {name!r}; choose one of {', '.join(PROVIDERS)}")
