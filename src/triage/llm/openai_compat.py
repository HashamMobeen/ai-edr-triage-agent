"""OpenAI-compatible chat completions (LM Studio, vLLM, llama.cpp server, OpenRouter, ...).

Tries a JSON-schema response format first. If the server rejects it, falls back to a
plain request with a JSON instruction and repair parsing, and remembers that choice.
"""

from __future__ import annotations

import json

import httpx

from triage.llm.base import Health, LLMError, LLMTimeout, LLMUnavailable, parse_json_object


class OpenAICompatibleProvider:
    name = "openai_compatible"

    def __init__(
        self,
        model: str,
        base_url: str = "http://localhost:1234/v1",
        api_key: str = "",
        *,
        client: httpx.Client | None = None,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self._headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        self._client = client or httpx.Client()
        self.supports_schema: bool | None = None

    def _post(self, payload: dict, timeout: float) -> httpx.Response:
        try:
            return self._client.post(
                f"{self.base_url}/chat/completions",
                json=payload,
                headers=self._headers,
                timeout=timeout,
            )
        except httpx.TimeoutException as exc:
            raise LLMTimeout(str(exc) or "request timed out") from exc
        except httpx.HTTPError as exc:
            raise LLMUnavailable(f"cannot reach {self.base_url}: {exc}") from exc

    def chat_json(
        self,
        messages: list[dict],
        schema: dict,
        *,
        temperature: float = 0.1,
        timeout: float = 60,
    ) -> dict:
        base = {"model": self.model, "messages": messages, "temperature": temperature}
        if self.supports_schema is not False:
            payload = {
                **base,
                "response_format": {
                    "type": "json_schema",
                    "json_schema": {"name": "triage_verdict", "schema": schema},
                },
            }
            resp = self._post(payload, timeout)
            if resp.status_code in (400, 422) and self.supports_schema is None:
                self.supports_schema = False
            else:
                self.supports_schema = resp.status_code < 400 or None
                return self._content(resp)
        instruction = {
            "role": "system",
            "content": "Reply with one JSON object only, matching this JSON schema:\n"
            + json.dumps(schema),
        }
        return self._content(self._post({**base, "messages": [*messages, instruction]}, timeout))

    @staticmethod
    def _content(resp: httpx.Response) -> dict:
        if resp.status_code in (401, 403):
            raise LLMUnavailable(f"authentication failed ({resp.status_code})")
        if resp.status_code >= 400:
            raise LLMError(f"server returned {resp.status_code}: {resp.text[:300]}")
        try:
            content = resp.json()["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, ValueError) as exc:
            raise LLMError("unexpected response shape") from exc
        return parse_json_object(content)

    def health(self) -> Health:
        h = Health(provider=self.name, model=self.model, reachable=False)
        try:
            resp = self._client.get(f"{self.base_url}/models", headers=self._headers, timeout=5)
            resp.raise_for_status()
        except httpx.HTTPError as exc:
            h.detail = f"cannot reach {self.base_url}: {exc.__class__.__name__}"
            return h
        h.reachable = True
        try:
            ids = {m.get("id") for m in resp.json().get("data", [])}
        except ValueError:
            ids = set()
        h.model_available = self.model in ids if ids else None
        if h.model_available is False:
            h.detail = "model not listed by the server"
        return h
