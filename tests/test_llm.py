import json

import httpx
import pytest
from pydantic import BaseModel

from triage.config import Settings
from triage.llm.anthropic import AnthropicProvider
from triage.llm.base import (
    InvalidModelOutput,
    LLMError,
    LLMProvider,
    LLMTimeout,
    LLMUnavailable,
    call_with_retry,
    parse_json_object,
)
from triage.llm.factory import build_provider
from triage.llm.fake import FakeProvider, OfflineProvider
from triage.llm.ollama import OllamaProvider
from triage.llm.openai_compat import OpenAICompatibleProvider

SCHEMA = {"type": "object", "properties": {"x": {"type": "integer"}}, "required": ["x"]}
MSGS = [{"role": "system", "content": "sys"}, {"role": "user", "content": "hi"}]


class X(BaseModel):
    x: int


def client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


# JSON parsing -----------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    ['{"x": 1}', '```json\n{"x": 1}\n```', 'Sure! Here it is: {"x": 1} hope that helps'],
)
def test_parse_json_object_repairs(text):
    assert parse_json_object(text) == {"x": 1}


@pytest.mark.parametrize("text", ["", "no json here", "[1, 2]", '{"x": 1'])
def test_parse_json_object_rejects(text):
    with pytest.raises(InvalidModelOutput):
        parse_json_object(text)


# Ollama -------------------------------------------------------------------


def test_ollama_sends_schema_in_format_field():
    seen = {}

    def handler(req):
        seen.update(json.loads(req.content))
        return httpx.Response(200, json={"message": {"content": '{"x": 3}'}})

    p = OllamaProvider("qwen2.5:7b-instruct", client=client(handler))
    assert p.chat_json(MSGS, SCHEMA, temperature=0.2) == {"x": 3}
    assert seen["format"] == SCHEMA and seen["stream"] is False
    assert seen["options"]["temperature"] == 0.2


def test_ollama_errors():
    def timeout(req):
        raise httpx.ReadTimeout("slow")

    def refused(req):
        raise httpx.ConnectError("refused")

    with pytest.raises(LLMTimeout):
        OllamaProvider("m", client=client(timeout)).chat_json(MSGS, SCHEMA)
    with pytest.raises(LLMUnavailable):
        OllamaProvider("m", client=client(refused)).chat_json(MSGS, SCHEMA)
    with pytest.raises(LLMUnavailable, match="ollama pull"):
        OllamaProvider("m", client=client(lambda r: httpx.Response(404))).chat_json(MSGS, SCHEMA)
    with pytest.raises(LLMError):
        OllamaProvider("m", client=client(lambda r: httpx.Response(500))).chat_json(MSGS, SCHEMA)


def test_ollama_health():
    tags = {"models": [{"name": "qwen2.5:7b-instruct"}, {"name": "llama3.1:latest"}]}
    ok = client(lambda r: httpx.Response(200, json=tags))
    assert OllamaProvider("qwen2.5:7b-instruct", client=ok).health().model_available
    assert OllamaProvider("llama3.1", client=ok).health().model_available
    missing = OllamaProvider("qwen2.5:3b-instruct", client=ok).health()
    assert missing.reachable and not missing.model_available and "pull" in missing.detail

    def refused(req):
        raise httpx.ConnectError("refused")

    down = OllamaProvider("m", client=client(refused)).health()
    assert not down.reachable and down.as_dict()["reachable"] is False


# OpenAI-compatible --------------------------------------------------------


def _completion(content):
    return {"choices": [{"message": {"content": content}}]}


def test_openai_compat_uses_json_schema():
    seen = []

    def handler(req):
        seen.append(json.loads(req.content))
        assert req.headers["Authorization"] == "Bearer k"
        return httpx.Response(200, json=_completion('{"x": 5}'))

    p = OpenAICompatibleProvider("m", "http://h/v1", "k", client=client(handler))
    assert p.chat_json(MSGS, SCHEMA) == {"x": 5}
    assert seen[0]["response_format"]["json_schema"]["schema"] == SCHEMA
    assert p.supports_schema is True


def test_openai_compat_falls_back_without_schema_support():
    seen = []

    def handler(req):
        body = json.loads(req.content)
        seen.append(body)
        if "response_format" in body:
            return httpx.Response(400, json={"error": "unsupported"})
        return httpx.Response(200, json=_completion('```json\n{"x": 7}\n```'))

    p = OpenAICompatibleProvider("m", "http://h/v1", client=client(handler))
    assert p.chat_json(MSGS, SCHEMA) == {"x": 7}
    assert p.supports_schema is False
    assert "JSON schema" in seen[1]["messages"][-1]["content"]
    p.chat_json(MSGS, SCHEMA)
    assert len(seen) == 3  # no second attempt with the schema


def test_openai_compat_errors_and_health():
    with pytest.raises(LLMUnavailable):
        OpenAICompatibleProvider("m", client=client(lambda r: httpx.Response(401))).chat_json(
            MSGS, SCHEMA
        )
    with pytest.raises(LLMError):
        OpenAICompatibleProvider(
            "m", client=client(lambda r: httpx.Response(200, json={"bad": 1}))
        ).chat_json(MSGS, SCHEMA)
    models = client(lambda r: httpx.Response(200, json={"data": [{"id": "m"}]}))
    assert OpenAICompatibleProvider("m", client=models).health().model_available
    assert OpenAICompatibleProvider("other", client=models).health().model_available is False


# Anthropic ----------------------------------------------------------------


def test_anthropic_forces_tool_call():
    seen = {}

    def handler(req):
        seen.update(json.loads(req.content))
        assert req.headers["x-api-key"] == "key"
        return httpx.Response(
            200,
            json={"content": [{"type": "tool_use", "name": "submit_verdict", "input": {"x": 9}}]},
        )

    p = AnthropicProvider("claude-haiku-5-5", "key", client=client(handler))
    assert p.chat_json(MSGS, SCHEMA) == {"x": 9}
    assert seen["system"] == "sys"
    assert seen["messages"] == [{"role": "user", "content": "hi"}]
    assert seen["tool_choice"] == {"type": "tool", "name": "submit_verdict"}
    assert seen["tools"][0]["input_schema"] == SCHEMA


def test_anthropic_requires_key_and_handles_text_reply():
    with pytest.raises(ValueError):
        AnthropicProvider("m", "")
    text_only = client(lambda r: httpx.Response(200, json={"content": [{"type": "text"}]}))
    with pytest.raises(InvalidModelOutput):
        AnthropicProvider("m", "k", client=text_only).chat_json(MSGS, SCHEMA)
    assert (
        AnthropicProvider("m", "k", client=client(lambda r: httpx.Response(200)))
        .health()
        .model_available
    )


# Factory ------------------------------------------------------------------


@pytest.mark.parametrize(
    "provider, cls",
    [
        ("ollama", OllamaProvider),
        ("openai_compatible", OpenAICompatibleProvider),
        ("fake", OfflineProvider),
    ],
)
def test_factory_switches_on_settings(provider, cls):
    p = build_provider(Settings(llm_provider=provider, llm_model="m"))
    assert isinstance(p, cls)
    assert isinstance(p, LLMProvider)


def test_factory_anthropic_uses_public_api_by_default():
    p = build_provider(Settings(llm_provider="anthropic", llm_model="m", llm_api_key="k"))
    assert isinstance(p, AnthropicProvider) and p.base_url.startswith("https://api.anthropic.com")


def test_factory_rejects_unknown():
    with pytest.raises(ValueError, match="unknown LLM_PROVIDER"):
        build_provider(Settings(llm_provider="nope"))


# Retry --------------------------------------------------------------------


def test_retry_succeeds_after_invalid_json():
    fake = FakeProvider(["not json", {"x": 2}])
    out = call_with_retry(fake, MSGS, SCHEMA, X.model_validate)
    assert out.ok and out.value.x == 2 and out.attempts == 2
    retry_msg = fake.calls[1][-1]["content"]
    assert "rejected" in retry_msg and "invalid JSON" in retry_msg


def test_retry_includes_validation_error():
    fake = FakeProvider([{"x": "abc"}, {"x": 4}])
    out = call_with_retry(fake, MSGS, SCHEMA, X.model_validate)
    assert out.ok and out.value.x == 4
    assert "x:" in fake.calls[1][-1]["content"]


def test_retry_gives_up_after_one_retry():
    fake = FakeProvider([LLMTimeout("t"), LLMTimeout("t"), {"x": 1}])
    out = call_with_retry(fake, MSGS, SCHEMA, X.model_validate)
    assert not out.ok and out.attempts == 2 and len(out.errors) == 2


def test_unavailable_is_not_retried():
    fake = FakeProvider([LLMUnavailable("down"), {"x": 1}])
    out = call_with_retry(fake, MSGS, SCHEMA, X.model_validate)
    assert not out.ok and out.attempts == 1


def test_fake_provider_modes():
    sticky = FakeProvider({"x": 1})
    assert sticky.chat_json(MSGS, SCHEMA) == sticky.chat_json(MSGS, SCHEMA)
    assert FakeProvider([lambda m: {"n": len(m)}]).chat_json(MSGS, SCHEMA) == {"n": 2}
    with pytest.raises(LLMError):
        FakeProvider().chat_json(MSGS, SCHEMA)
    assert FakeProvider().health().reachable
