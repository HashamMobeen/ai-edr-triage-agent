"""Optional Anthropic provider, used only when an API key is configured.

Structured output is obtained by forcing a single tool call whose input schema is the
verdict schema, so the reply is always a JSON object.
"""

from __future__ import annotations

import httpx

from triage.llm.base import Health, InvalidModelOutput, LLMError, LLMTimeout, LLMUnavailable

API_URL = "https://api.anthropic.com/v1"
API_VERSION = "2023-06-01"
TOOL_NAME = "submit_verdict"


class AnthropicProvider:
    name = "anthropic"

    def __init__(
        self,
        model: str,
        api_key: str,
        base_url: str = API_URL,
        *,
        client: httpx.Client | None = None,
        max_tokens: int = 1024,
    ) -> None:
        if not api_key:
            raise ValueError("the anthropic provider needs LLM_API_KEY")
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.max_tokens = max_tokens
        self._headers = {"x-api-key": api_key, "anthropic-version": API_VERSION}
        self._client = client or httpx.Client()

    def chat_json(
        self,
        messages: list[dict],
        schema: dict,
        *,
        temperature: float = 0.1,
        timeout: float = 60,
    ) -> dict:
        system = "\n\n".join(m["content"] for m in messages if m["role"] == "system")
        convo = [m for m in messages if m["role"] in ("user", "assistant")]
        payload = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "temperature": temperature,
            "system": system,
            "messages": convo,
            "tools": [
                {
                    "name": TOOL_NAME,
                    "description": "Submit the triage verdict.",
                    "input_schema": schema,
                }
            ],
            "tool_choice": {"type": "tool", "name": TOOL_NAME},
        }
        try:
            resp = self._client.post(
                f"{self.base_url}/messages", json=payload, headers=self._headers, timeout=timeout
            )
        except httpx.TimeoutException as exc:
            raise LLMTimeout(str(exc) or "request timed out") from exc
        except httpx.HTTPError as exc:
            raise LLMUnavailable(f"cannot reach {self.base_url}: {exc}") from exc
        if resp.status_code in (401, 403):
            raise LLMUnavailable(f"authentication failed ({resp.status_code})")
        if resp.status_code >= 400:
            raise LLMError(f"API returned {resp.status_code}: {resp.text[:300]}")
        for block in resp.json().get("content", []):
            if block.get("type") == "tool_use" and isinstance(block.get("input"), dict):
                return block["input"]
        raise InvalidModelOutput("no tool call in response", resp.text[:2000])

    def health(self) -> Health:
        h = Health(provider=self.name, model=self.model, reachable=False)
        try:
            resp = self._client.get(
                f"{self.base_url}/models/{self.model}", headers=self._headers, timeout=5
            )
        except httpx.HTTPError as exc:
            h.detail = f"cannot reach {self.base_url}: {exc.__class__.__name__}"
            return h
        h.reachable = resp.status_code < 500
        h.model_available = resp.status_code == 200
        if resp.status_code != 200:
            h.detail = f"models endpoint returned {resp.status_code}"
        return h
