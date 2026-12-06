"""Ollama provider. Uses the JSON schema in the ``format`` field for constrained output."""

from __future__ import annotations

import httpx

from triage.llm.base import Health, LLMError, LLMTimeout, LLMUnavailable, parse_json_object


class OllamaProvider:
    name = "ollama"

    def __init__(
        self,
        model: str,
        base_url: str = "http://localhost:11434",
        *,
        client: httpx.Client | None = None,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self._client = client or httpx.Client()

    def chat_json(
        self,
        messages: list[dict],
        schema: dict,
        *,
        temperature: float = 0.1,
        timeout: float = 60,
    ) -> dict:
        payload = {
            "model": self.model,
            "messages": messages,
            "format": schema,
            "stream": False,
            "options": {"temperature": temperature},
        }
        try:
            resp = self._client.post(f"{self.base_url}/api/chat", json=payload, timeout=timeout)
        except httpx.TimeoutException as exc:
            raise LLMTimeout(str(exc) or "request timed out") from exc
        except httpx.HTTPError as exc:
            raise LLMUnavailable(f"cannot reach Ollama at {self.base_url}: {exc}") from exc
        if resp.status_code == 404:
            raise LLMUnavailable(f"model {self.model!r} not found; run: ollama pull {self.model}")
        if resp.status_code >= 400:
            raise LLMError(f"Ollama returned {resp.status_code}: {resp.text[:300]}")
        content = resp.json().get("message", {}).get("content", "")
        return parse_json_object(content)

    def health(self) -> Health:
        h = Health(provider=self.name, model=self.model, reachable=False)
        try:
            resp = self._client.get(f"{self.base_url}/api/tags", timeout=5)
            resp.raise_for_status()
        except httpx.HTTPError as exc:
            h.detail = f"cannot reach {self.base_url}: {exc.__class__.__name__}"
            return h
        h.reachable = True
        names = {m.get("name", "") for m in resp.json().get("models", [])}
        wanted = self.model if ":" in self.model else f"{self.model}:latest"
        h.model_available = wanted in names or self.model in names
        if not h.model_available:
            h.detail = f"model not pulled; run: ollama pull {self.model}"
        return h
