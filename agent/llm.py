"""LLM provider clients, retry/backoff, disk cache, and provider registry."""

from __future__ import annotations

from abc import ABC, abstractmethod
import base64
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import time
from typing import Any, Callable

from dotenv import load_dotenv
from google import genai
from google.genai import errors as genai_errors
from google.genai import types as genai_types
import httpx
import openai

DEFAULT_CACHE_DIR = Path(__file__).resolve().parent.parent / "results" / "cache"
MAX_RETRIES = 5
DEFAULT_RETRY_BASE_DELAY = 1.0
MAX_RATE_LIMIT_WAIT_S = 120.0


class DailyLimitError(RuntimeError):
    """Raised when a provider reports a per-day limit or asks to wait over 120 seconds."""

# Cost per 1M tokens in USD: (input_per_1m, output_per_1m).
# Free-tier models default to 0.0, while keeping the cost calculation path intact.
PRICES: dict[str, tuple[float, float]] = {
    "gemini-2.5-flash": (0.0, 0.0),
    "gemini-2.5-flash-lite": (0.0, 0.0),
    "llama-3.3-70b-versatile": (0.0, 0.0),
}


@dataclass
class LLMResponse:
    """Normalized response returned by every LLMClient."""

    text: str
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    input_tokens: int = 0
    output_tokens: int = 0
    latency_s: float = 0.0
    cached: bool = False
    cost_usd: float = 0.0
    raw: Any = None


def estimate_cost(model: str, input_tokens: int, output_tokens: int) -> float:
    """Estimate USD cost for a call using the PRICES table."""
    in_per_1m, out_per_1m = PRICES.get(model, (0.0, 0.0))
    return (input_tokens * in_per_1m + output_tokens * out_per_1m) / 1_000_000.0


def _is_retryable_error(exc: Exception) -> bool:
    """Return True for rate-limit (429), transient 5xx, and connection/timeout errors."""
    if isinstance(
        exc,
        (
            openai.RateLimitError,
            openai.InternalServerError,
            openai.APIConnectionError,
            httpx.TransportError,
        ),
    ):
        return True
    if isinstance(exc, openai.APIStatusError):
        return exc.status_code == 429 or 500 <= exc.status_code < 600
    if isinstance(exc, genai_errors.APIError):
        code = getattr(exc, "code", None)
        return code == 429 or (isinstance(code, int) and 500 <= code < 600)

    status = getattr(exc, "status_code", None)
    if status is None:
        status = getattr(exc, "code", None)
    return isinstance(status, int) and (status == 429 or 500 <= status < 600)


def _is_rate_limit_error(exc: Exception) -> bool:
    """Return True for HTTP 429 rate-limit errors."""
    if isinstance(exc, openai.RateLimitError):
        return True
    if isinstance(exc, (openai.APIStatusError, genai_errors.APIError)):
        status = getattr(exc, "status_code", None)
        if status is None:
            status = getattr(exc, "code", None)
        return status == 429
    status = getattr(exc, "status_code", None)
    if status is None:
        status = getattr(exc, "code", None)
    return status == 429


def _is_daily_limit_error(exc: Exception) -> bool:
    """Return True if an error message or payload indicates a per-day quota limit."""
    chunks = [str(exc)]
    for attr in ("details", "body"):
        val = getattr(exc, attr, None)
        if val is not None:
            chunks.append(json.dumps(val, default=str))
    haystack = " ".join(chunks).lower()
    markers = (
        "perday",
        "per_day",
        "per day",
        "requestsperday",
        "tokensperday",
        "daily limit",
        "daily quota",
    )
    return any(marker in haystack for marker in markers)


def _find_retry_delay(obj: Any) -> float | None:
    """Recursively find a Gemini `retryDelay` value (e.g. '34s' or '1.5s')."""
    if isinstance(obj, dict):
        for key, val in obj.items():
            if key == "retryDelay":
                if isinstance(val, (int, float)):
                    return float(val)
                if isinstance(val, str):
                    cleaned = val.strip().rstrip("sS")
                    try:
                        return float(cleaned)
                    except ValueError:
                        return None
            found = _find_retry_delay(val)
            if found is not None:
                return found
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            found = _find_retry_delay(item)
            if found is not None:
                return found
    return None


def _extract_retry_after_seconds(exc: Exception) -> float | None:
    """Extract provider-requested wait time from Groq retry-after or Gemini retryDelay."""
    response = getattr(exc, "response", None)
    headers = getattr(response, "headers", None) if response is not None else None
    if headers is not None:
        raw_header = headers.get("retry-after") or headers.get("Retry-After")
        if raw_header is not None:
            try:
                return float(str(raw_header).strip())
            except ValueError:
                pass

    for attr in ("details", "body"):
        val = getattr(exc, attr, None)
        if val is not None:
            found = _find_retry_delay(val)
            if found is not None:
                return found

    match = re.search(r"""retryDelay["']?\s*[:=]\s*["']?(\d+(?:\.\d+)?)s""", str(exc))
    if match:
        return float(match.group(1))
    return None


def _compute_cache_key(
    provider: str,
    model: str,
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]] | None,
    temperature: float,
    trial: int = 1,
) -> str:
    """Return a deterministic SHA-256 hex digest for a chat request."""
    payload: dict[str, Any] = {
        "provider": provider,
        "model": model,
        "messages": messages,
        "tools": tools or [],
        "temperature": temperature,
    }
    if trial > 1:
        payload["trial"] = trial
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=True, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _resolve_tool_names(messages: list[dict[str, Any]]) -> dict[str, str]:
    """Map tool_call_id -> tool name from prior assistant messages."""
    id_to_name: dict[str, str] = {}
    for msg in messages:
        if msg.get("role") == "assistant":
            for tc in msg.get("tool_calls") or []:
                tc_id = tc.get("id")
                tc_name = tc.get("name")
                if tc_id and tc_name:
                    id_to_name[str(tc_id)] = str(tc_name)
    return id_to_name


class LLMClient(ABC):
    """Abstract base client providing caching, retries, latency tracking, and cost estimation."""

    def __init__(
        self,
        *,
        provider: str,
        model: str,
        api_key: str,
        base_url: str | None = None,
        cache_dir: Path | str | None = DEFAULT_CACHE_DIR,
        max_retries: int = MAX_RETRIES,
        retry_base_delay: float = DEFAULT_RETRY_BASE_DELAY,
        sleep_fn: Callable[[float], None] = time.sleep,
        trial: int = 1,
    ) -> None:
        self.provider = provider
        self.model = model
        self.api_key = api_key
        self.base_url = base_url
        self.cache_dir = Path(cache_dir) if cache_dir is not None else None
        self.max_retries = max_retries
        self.retry_base_delay = retry_base_delay
        self._sleep = sleep_fn
        self.trial = trial

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.0,
    ) -> LLMResponse:
        """Send a chat request with disk caching and exponential-backoff retries."""
        cache_path: Path | None = None
        if self.cache_dir is not None:
            key = _compute_cache_key(
                self.provider,
                self.model,
                messages,
                tools,
                temperature,
                trial=self.trial,
            )
            cache_path = self.cache_dir / f"{key}.json"
            if cache_path.is_file():
                cached_data = json.loads(cache_path.read_text(encoding="utf-8"))
                return LLMResponse(
                    text=cached_data.get("text", ""),
                    tool_calls=cached_data.get("tool_calls", []),
                    input_tokens=cached_data.get("input_tokens", 0),
                    output_tokens=cached_data.get("output_tokens", 0),
                    latency_s=float(cached_data.get("latency_s", 0.0)),
                    cached=True,
                    cost_usd=cached_data.get("cost_usd", 0.0),
                    raw=cached_data.get("raw"),
                )

        start = time.perf_counter()
        response, slept_s = self._call_with_retry(messages, tools, temperature)
        response.latency_s = max(0.0, (time.perf_counter() - start) - slept_s)
        response.cached = False
        response.cost_usd = estimate_cost(self.model, response.input_tokens, response.output_tokens)

        if cache_path is not None:
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            serializable = {
                "text": response.text,
                "tool_calls": response.tool_calls,
                "input_tokens": response.input_tokens,
                "output_tokens": response.output_tokens,
                "latency_s": response.latency_s,
                "cost_usd": response.cost_usd,
                "raw": None,
            }
            cache_path.write_text(json.dumps(serializable, indent=2), encoding="utf-8")

        return response

    def _call_with_retry(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        temperature: float,
    ) -> tuple[LLMResponse, float]:
        """Retry `_send` on rate-limit and 5xx errors; return (response, total_sleep_s)."""
        last_exc: Exception | None = None
        total_sleep_s = 0.0
        for attempt in range(self.max_retries):
            try:
                return self._send(messages, tools, temperature), total_sleep_s
            except Exception as exc:
                if _is_rate_limit_error(exc):
                    if _is_daily_limit_error(exc):
                        raise DailyLimitError(f"Daily rate limit hit: {exc}") from exc
                    retry_after = _extract_retry_after_seconds(exc)
                    if retry_after is not None:
                        delay = retry_after + 1.0
                    else:
                        delay = self.retry_base_delay * (2**attempt)
                    if delay > MAX_RATE_LIMIT_WAIT_S:
                        raise DailyLimitError(
                            f"Rate limit wait ({delay:.1f}s) exceeds {MAX_RATE_LIMIT_WAIT_S:.0f}s: {exc}"
                        ) from exc
                elif _is_retryable_error(exc):
                    delay = self.retry_base_delay * (2**attempt)
                else:
                    raise

                if attempt == self.max_retries - 1:
                    raise
                last_exc = exc
                self._sleep(delay)
                total_sleep_s += delay
        assert last_exc is not None
        raise last_exc

    @abstractmethod
    def _send(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        temperature: float,
    ) -> LLMResponse:
        """Provider-specific API call returning an LLMResponse."""


class GeminiClient(LLMClient):
    """LLMClient backed by the official google-genai SDK."""

    def __init__(
        self,
        *,
        provider: str,
        model: str,
        api_key: str,
        base_url: str | None = None,
        client: Any | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(provider=provider, model=model, api_key=api_key, base_url=base_url, **kwargs)
        self._client = client if client is not None else genai.Client(api_key=api_key)

    def _convert_messages(
        self, messages: list[dict[str, Any]]
    ) -> tuple[str | None, list[genai_types.Content]]:
        """Convert shared messages into Gemini (system_instruction, contents)."""
        system_parts: list[str] = []
        contents: list[genai_types.Content] = []
        id_to_name = _resolve_tool_names(messages)

        for msg in messages:
            role = msg.get("role", "user")
            content = msg.get("content")

            if role == "system":
                if content:
                    system_parts.append(str(content))
                continue

            if role == "user":
                contents.append(
                    genai_types.Content(
                        role="user",
                        parts=[genai_types.Part.from_text(text=str(content or ""))],
                    )
                )
            elif role == "assistant":
                parts: list[genai_types.Part] = []
                if content:
                    parts.append(genai_types.Part.from_text(text=str(content)))
                for tc in msg.get("tool_calls") or []:
                    part = genai_types.Part.from_function_call(
                        name=tc["name"],
                        args=tc.get("args") or {},
                    )
                    sig_val = tc.get("thought_signature")
                    if isinstance(sig_val, str) and sig_val:
                        part.thought_signature = base64.b64decode(sig_val.encode("ascii"))
                    elif isinstance(sig_val, bytes) and sig_val:
                        part.thought_signature = sig_val
                    parts.append(part)
                if not parts:
                    parts.append(genai_types.Part.from_text(text=""))
                contents.append(genai_types.Content(role="model", parts=parts))
            elif role == "tool":
                tc_id = str(msg.get("tool_call_id") or "")
                func_name = msg.get("name") or id_to_name.get(tc_id) or "tool"
                payload = content if isinstance(content, dict) else {"result": str(content or "")}
                fr_part = genai_types.Part.from_function_response(
                    name=func_name,
                    response=payload,
                )
                if (
                    contents
                    and contents[-1].role == "user"
                    and contents[-1].parts
                    and all(getattr(p, "function_response", None) is not None for p in contents[-1].parts)
                ):
                    contents[-1].parts.append(fr_part)
                else:
                    contents.append(
                        genai_types.Content(
                            role="user",
                            parts=[fr_part],
                        )
                    )
            else:
                raise ValueError(f"Unsupported message role: {role!r}")

        system_instruction = "\n\n".join(system_parts) if system_parts else None
        return system_instruction, contents

    def _convert_tools(self, tools: list[dict[str, Any]] | None) -> list[genai_types.Tool] | None:
        """Convert shared tool schemas to Gemini FunctionDeclarations."""
        if not tools:
            return None
        declarations = [
            genai_types.FunctionDeclaration(
                name=tool["name"],
                description=tool.get("description", ""),
                parameters_json_schema=tool.get("parameters"),
            )
            for tool in tools
        ]
        return [genai_types.Tool(function_declarations=declarations)]

    def _send(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        temperature: float,
    ) -> LLMResponse:
        system_instruction, contents = self._convert_messages(messages)
        gemini_tools = self._convert_tools(tools)

        config = genai_types.GenerateContentConfig(
            temperature=temperature,
            system_instruction=system_instruction,
            tools=gemini_tools,
        )
        resp = self._client.models.generate_content(
            model=self.model,
            contents=contents,
            config=config,
        )

        text_chunks: list[str] = []
        tool_calls: list[dict[str, Any]] = []
        candidates = getattr(resp, "candidates", None) or []
        if candidates and getattr(candidates[0], "content", None):
            for idx, part in enumerate(getattr(candidates[0].content, "parts", None) or []):
                part_text = getattr(part, "text", None)
                if part_text:
                    text_chunks.append(part_text)
                fc = getattr(part, "function_call", None)
                if fc is not None:
                    call_entry: dict[str, Any] = {
                        "id": getattr(fc, "id", None) or f"call_{idx}",
                        "name": fc.name,
                        "args": dict(fc.args or {}),
                    }
                    sig = getattr(part, "thought_signature", None)
                    if isinstance(sig, bytes) and sig:
                        call_entry["thought_signature"] = base64.b64encode(sig).decode("ascii")
                    tool_calls.append(call_entry)

        usage = getattr(resp, "usage_metadata", None)
        input_tokens = int(getattr(usage, "prompt_token_count", 0) or 0)
        output_tokens = int(getattr(usage, "candidates_token_count", 0) or 0)

        return LLMResponse(
            text="".join(text_chunks),
            tool_calls=tool_calls,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            raw=resp,
        )


class OpenAICompatClient(LLMClient):
    """LLMClient for OpenAI-compatible APIs (such as Groq)."""

    def __init__(
        self,
        *,
        provider: str,
        model: str,
        api_key: str,
        base_url: str | None = None,
        client: Any | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(provider=provider, model=model, api_key=api_key, base_url=base_url, **kwargs)
        self._client = (
            client
            if client is not None
            else openai.OpenAI(api_key=api_key, base_url=base_url, max_retries=0)
        )

    def _convert_messages(self, messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Convert shared messages into OpenAI Chat Completions format."""
        converted: list[dict[str, Any]] = []
        for msg in messages:
            role = msg.get("role", "user")
            content = msg.get("content")

            if role in ("system", "user"):
                converted.append({"role": role, "content": str(content or "")})
            elif role == "assistant":
                entry: dict[str, Any] = {"role": "assistant"}
                raw_tool_calls = msg.get("tool_calls") or []
                if content is not None and content != "":
                    entry["content"] = str(content)
                elif not raw_tool_calls:
                    entry["content"] = ""
                else:
                    entry["content"] = None

                if raw_tool_calls:
                    entry["tool_calls"] = [
                        {
                            "id": tc.get("id") or f"call_{idx}",
                            "type": "function",
                            "function": {
                                "name": tc["name"],
                                "arguments": json.dumps(tc.get("args") or {}),
                            },
                        }
                        for idx, tc in enumerate(raw_tool_calls)
                    ]
                converted.append(entry)
            elif role == "tool":
                converted.append(
                    {
                        "role": "tool",
                        "tool_call_id": str(msg.get("tool_call_id") or ""),
                        "content": content if isinstance(content, str) else json.dumps(content),
                    }
                )
            else:
                raise ValueError(f"Unsupported message role: {role!r}")

        return converted

    def _convert_tools(self, tools: list[dict[str, Any]] | None) -> list[dict[str, Any]] | None:
        """Convert shared tool schemas to OpenAI function-calling tool definitions."""
        if not tools:
            return None
        return [
            {
                "type": "function",
                "function": {
                    "name": tool["name"],
                    "description": tool.get("description", ""),
                    "parameters": tool.get("parameters", {"type": "object", "properties": {}}),
                },
            }
            for tool in tools
        ]

    def _send(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        temperature: float,
    ) -> LLMResponse:
        kwargs: dict[str, Any] = {
            "model": self.model,
            "messages": self._convert_messages(messages),
            "temperature": temperature,
        }
        converted_tools = self._convert_tools(tools)
        if converted_tools:
            kwargs["tools"] = converted_tools

        resp = self._client.chat.completions.create(**kwargs)
        message = resp.choices[0].message
        text = message.content or ""

        tool_calls: list[dict[str, Any]] = []
        for tc in getattr(message, "tool_calls", None) or []:
            raw_args = getattr(tc.function, "arguments", "") or "{}"
            try:
                parsed_args = json.loads(raw_args)
            except json.JSONDecodeError:
                parsed_args = {"_raw": raw_args}
            tool_calls.append(
                {
                    "id": tc.id,
                    "name": tc.function.name,
                    "args": parsed_args,
                }
            )

        usage = getattr(resp, "usage", None)
        input_tokens = int(getattr(usage, "prompt_tokens", 0) or 0)
        output_tokens = int(getattr(usage, "completion_tokens", 0) or 0)

        return LLMResponse(
            text=text,
            tool_calls=tool_calls,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            raw=resp,
        )


PROVIDERS: dict[str, dict[str, Any]] = {
    "gemini": {
        "client_class": GeminiClient,
        "model": "gemini-3.8-flash",
        "base_url": None,
        "api_key_env": "GEMINI_API_KEY",
    },
    "gemini-lite": {
        "client_class": GeminiClient,
        "model": "gemini-3.5-flash-lite",
        "base_url": None,
        "api_key_env": "GEMINI_API_KEY",
    },
    "groq": {
        "client_class": OpenAICompatClient,
        "model": "openai/gpt-oss-120b",
        "base_url": "https://api.groq.com/openai/v1",
        "api_key_env": "GROQ_API_KEY",
    },
}


def get_client(
    provider_name: str,
    *,
    cache_dir: Path | str | None = DEFAULT_CACHE_DIR,
    load_env: bool = True,
    trial: int = 1,
) -> LLMClient | None:
    """Instantiate a configured provider client, or return None if its API key is missing."""
    if provider_name not in PROVIDERS:
        raise ValueError(
            f"Unknown provider {provider_name!r}. Available: {', '.join(PROVIDERS)}"
        )

    if load_env:
        load_dotenv()

    cfg = PROVIDERS[provider_name]
    env_var = cfg["api_key_env"]
    api_key = os.environ.get(env_var, "").strip()
    if not api_key:
        print(f"Skipping provider '{provider_name}': {env_var} is not set.")
        return None

    client_cls: type[LLMClient] = cfg["client_class"]
    return client_cls(
        provider=provider_name,
        model=cfg["model"],
        api_key=api_key,
        base_url=cfg["base_url"],
        cache_dir=cache_dir,
        trial=trial,
    )


def load_configured_clients(
    *,
    cache_dir: Path | str | None = DEFAULT_CACHE_DIR,
    load_env: bool = True,
) -> dict[str, LLMClient]:
    """Return clients for all PROVIDERS whose API keys are present in the environment."""
    if load_env:
        load_dotenv()

    clients: dict[str, LLMClient] = {}
    for name in PROVIDERS:
        client = get_client(name, cache_dir=cache_dir, load_env=False)
        if client is not None:
            clients[name] = client
    return clients
