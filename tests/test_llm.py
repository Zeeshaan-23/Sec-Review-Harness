"""Unit tests for agent/llm.py with mocked providers."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import httpx
import openai
import pytest

from agent.llm import (
    LLMClient,
    LLMResponse,
    OpenAICompatClient,
    GeminiClient,
    PRICES,
    PROVIDERS,
    estimate_cost,
    get_client,
    load_configured_clients,
)


class _DummyClient(LLMClient):
    """In-memory test double for LLMClient."""

    def __init__(self, responses: list[LLMResponse | Exception], **kwargs: Any) -> None:
        super().__init__(provider="dummy", model="dummy-model", api_key="test-key", **kwargs)
        self._responses = list(responses)
        self.calls: int = 0

    def _send(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        temperature: float,
    ) -> LLMResponse:
        self.calls += 1
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


class _StatusError(Exception):
    def __init__(self, status_code: int, message: str = "error") -> None:
        super().__init__(message)
        self.status_code = status_code


def test_disk_cache_hit_and_miss(tmp_path) -> None:
    client = _DummyClient(
        responses=[
            LLMResponse(text="first", tool_calls=[{"id": "1", "name": "ping", "args": {}}], input_tokens=10, output_tokens=5),
            LLMResponse(text="second", input_tokens=12, output_tokens=6),
        ],
        cache_dir=tmp_path,
    )
    msgs = [{"role": "user", "content": "hello"}]

    r1 = client.chat(msgs, tools=None, temperature=0.0)
    assert r1.text == "first"
    assert r1.cached is False
    assert r1.tool_calls == [{"id": "1", "name": "ping", "args": {}}]
    assert client.calls == 1

    # Identical request hits the disk cache without calling _send again.
    r2 = client.chat(msgs, tools=None, temperature=0.0)
    assert r2.text == "first"
    assert r2.cached is True
    assert r2.latency_s == 0.0
    assert r2.tool_calls == [{"id": "1", "name": "ping", "args": {}}]
    assert client.calls == 1

    # Changing temperature produces a cache miss.
    r3 = client.chat(msgs, tools=None, temperature=0.7)
    assert r3.text == "second"
    assert r3.cached is False
    assert client.calls == 2


def test_retry_exponential_backoff_recovers_on_rate_limit_and_5xx(tmp_path) -> None:
    sleeps: list[float] = []
    req = httpx.Request("POST", "https://example.com/v1/chat/completions")
    rate_limit_err = openai.RateLimitError(
        "rate limited",
        response=httpx.Response(429, request=req),
        body=None,
    )
    server_err = _StatusError(503, "service unavailable")

    client = _DummyClient(
        responses=[
            rate_limit_err,
            server_err,
            LLMResponse(text="recovered", input_tokens=3, output_tokens=2),
        ],
        cache_dir=tmp_path,
        max_retries=5,
        retry_base_delay=1.0,
        sleep_fn=sleeps.append,
    )

    resp = client.chat([{"role": "user", "content": "hi"}])
    assert resp.text == "recovered"
    assert client.calls == 3
    assert sleeps == [1.0, 2.0]


def test_retry_stops_after_max_5_tries(tmp_path) -> None:
    sleeps: list[float] = []
    errors = [_StatusError(500, f"fail {i}") for i in range(5)]

    client = _DummyClient(
        responses=errors,
        cache_dir=tmp_path,
        max_retries=5,
        retry_base_delay=0.5,
        sleep_fn=sleeps.append,
    )

    with pytest.raises(_StatusError, match="fail 4"):
        client.chat([{"role": "user", "content": "hi"}])

    assert client.calls == 5
    assert sleeps == [0.5, 1.0, 2.0, 4.0]


def test_non_retryable_4xx_fails_immediately(tmp_path) -> None:
    sleeps: list[float] = []
    client = _DummyClient(
        responses=[_StatusError(400, "bad request")],
        cache_dir=tmp_path,
        max_retries=5,
        sleep_fn=sleeps.append,
    )

    with pytest.raises(_StatusError, match="bad request"):
        client.chat([{"role": "user", "content": "hi"}])

    assert client.calls == 1
    assert sleeps == []


def test_openai_compat_message_conversion_and_tool_calls(tmp_path) -> None:
    captured: dict[str, Any] = {}

    class _FakeCompletions:
        def create(self, **kwargs: Any) -> Any:
            captured.update(kwargs)
            return SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        message=SimpleNamespace(
                            content="Calling tool",
                            tool_calls=[
                                SimpleNamespace(
                                    id="tc_1",
                                    function=SimpleNamespace(
                                        name="echo",
                                        arguments=json.dumps({"msg": "hi"}),
                                    ),
                                )
                            ],
                        )
                    )
                ],
                usage=SimpleNamespace(prompt_tokens=15, completion_tokens=7),
            )

    fake_sdk = SimpleNamespace(chat=SimpleNamespace(completions=_FakeCompletions()))
    client = OpenAICompatClient(
        provider="groq",
        model="llama-3.3-70b-versatile",
        api_key="k",
        base_url="https://api.groq.com/openai/v1",
        client=fake_sdk,
        cache_dir=tmp_path,
    )

    messages = [
        {"role": "system", "content": "Be brief."},
        {"role": "user", "content": "Say hi and call echo."},
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [{"id": "prev_1", "name": "echo", "args": {"msg": "test"}}],
        },
        {"role": "tool", "tool_call_id": "prev_1", "content": "test"},
    ]
    tools = [
        {
            "name": "echo",
            "description": "Echo a message.",
            "parameters": {
                "type": "object",
                "properties": {"msg": {"type": "string"}},
                "required": ["msg"],
            },
        }
    ]

    resp = client.chat(messages, tools=tools, temperature=0.2)
    assert resp.text == "Calling tool"
    assert resp.tool_calls == [{"id": "tc_1", "name": "echo", "args": {"msg": "hi"}}]
    assert resp.input_tokens == 15
    assert resp.output_tokens == 7
    assert captured["messages"][2]["tool_calls"][0]["function"]["name"] == "echo"
    assert captured["messages"][3] == {"role": "tool", "tool_call_id": "prev_1", "content": "test"}
    assert captured["tools"][0]["type"] == "function"


def test_gemini_client_message_conversion_and_tool_calls(tmp_path) -> None:
    captured: dict[str, Any] = {}

    class _FakeModels:
        def generate_content(self, **kwargs: Any) -> Any:
            captured.update(kwargs)
            return SimpleNamespace(
                candidates=[
                    SimpleNamespace(
                        content=SimpleNamespace(
                            parts=[
                                SimpleNamespace(text="Hi there!", function_call=None),
                                SimpleNamespace(
                                    text=None,
                                    function_call=SimpleNamespace(
                                        id="g_1",
                                        name="echo",
                                        args={"msg": "hello"},
                                    ),
                                ),
                            ]
                        )
                    )
                ],
                usage_metadata=SimpleNamespace(prompt_token_count=20, candidates_token_count=9),
            )

    fake_sdk = SimpleNamespace(models=_FakeModels())
    client = GeminiClient(
        provider="gemini",
        model="gemini-2.5-flash",
        api_key="k",
        client=fake_sdk,
        cache_dir=tmp_path,
    )

    messages = [
        {"role": "system", "content": "System prompt"},
        {"role": "user", "content": "User prompt"},
        {
            "role": "assistant",
            "content": "Thinking",
            "tool_calls": [{"id": "call_0", "name": "echo", "args": {"msg": "one"}}],
        },
        {"role": "tool", "tool_call_id": "call_0", "content": "one"},
    ]
    tools = [
        {
            "name": "echo",
            "description": "Echo a message.",
            "parameters": {
                "type": "object",
                "properties": {"msg": {"type": "string"}},
                "required": ["msg"],
            },
        }
    ]

    resp = client.chat(messages, tools=tools, temperature=0.1)
    assert resp.text == "Hi there!"
    assert resp.tool_calls == [{"id": "g_1", "name": "echo", "args": {"msg": "hello"}}]
    assert resp.input_tokens == 20
    assert resp.output_tokens == 9
    assert captured["config"].system_instruction == "System prompt"
    # Tool result message resolves its function name from prior assistant tool_calls.
    tool_resp_part = captured["contents"][-1].parts[0].function_response
    assert tool_resp_part.name == "echo"
    assert tool_resp_part.response == {"result": "one"}


def test_missing_api_keys_skip_providers_gracefully(monkeypatch, capsys) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)

    assert get_client("gemini", load_env=False) is None
    clients = load_configured_clients(load_env=False)
    assert clients == {}

    output = capsys.readouterr().out
    assert "Skipping provider 'gemini': GEMINI_API_KEY is not set." in output
    assert "Skipping provider 'groq': GROQ_API_KEY is not set." in output


def test_cost_estimation_uses_prices_dict(monkeypatch) -> None:
    monkeypatch.setitem(PRICES, "paid-test-model", (2.0, 6.0))
    cost = estimate_cost("paid-test-model", input_tokens=500_000, output_tokens=250_000)
    assert cost == pytest.approx(2.5)
    assert estimate_cost(PROVIDERS["gemini"]["model"], 1000, 1000) == 0.0
