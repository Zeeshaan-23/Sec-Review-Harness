"""Agent execution loop, tool dispatch, stop conditions, and JSONL tracing."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import time
from typing import Any
from uuid import uuid4

from agent.llm import LLMClient, LLMResponse
from agent.prompts import SUBMIT_FINDINGS_SPEC, SYSTEM_PROMPT
from agent.schema import Finding, ParseResult, Task, parse_findings
from agent.tools import (
    TOOL_SPECS,
    Sandbox,
    SandboxError,
    check_dependencies,
    grep_code,
    list_files,
    read_file,
)

MAX_TRACE_RESULT_CHARS = 2000


@dataclass
class AgentConfig:
    """Configuration for a single agent run."""

    max_steps: int = 20
    max_tokens_total: int = 60000
    repeat_window: int = 3
    temperature: float = 0.0
    repo_root: Path | None = None
    traces_dir: Path | None = None
    run_id: str | None = None


@dataclass
class RunResult:
    """Structured outcome of running the security review agent on a task."""

    findings: list[Finding] = field(default_factory=list)
    stop_reason: str = ""
    steps: int = 0
    tokens: int = 0
    latency_s: float = 0.0
    cost: float = 0.0
    trace_path: Path = field(default_factory=Path)


def _truncate_text(text: str, limit: int = MAX_TRACE_RESULT_CHARS) -> str:
    if len(text) <= limit:
        return text
    suffix = "... [truncated]"
    return text[: max(0, limit - len(suffix))] + suffix


def _normalize_value(value: Any) -> Any:
    if isinstance(value, str):
        return " ".join(value.strip().split())
    if isinstance(value, dict):
        return {str(k): _normalize_value(v) for k, v in sorted(value.items())}
    if isinstance(value, list):
        return [_normalize_value(v) for v in value]
    return value


def _call_signature(name: str, args: dict[str, Any]) -> tuple[str, str]:
    """Return a normalized (tool_name, canonical_args_json) key for repeat detection."""
    normalized = _normalize_value(args)
    return (name, json.dumps(normalized, sort_keys=True, ensure_ascii=True, default=str))


def _execute_tool(sandbox: Sandbox, name: str, args: dict[str, Any]) -> str:
    """Dispatch a single read-only tool call through agent/tools.py."""
    try:
        if name == "list_files":
            return json.dumps(list_files(sandbox))
        if name == "read_file":
            path = str(args.get("path", ""))
            start = int(args.get("start", 1))
            end = int(args.get("end", 200))
            return read_file(sandbox, path=path, start=start, end=end)
        if name == "grep_code":
            pattern = str(args.get("pattern", ""))
            path = args.get("path")
            hits = grep_code(sandbox, pattern=pattern, path=str(path) if path is not None else None)
            return json.dumps(hits)
        if name == "check_dependencies":
            manifest_path = str(args.get("manifest_path", ""))
            vulns = check_dependencies(sandbox, manifest_path=manifest_path)
            return json.dumps(vulns)
        return f"Tool error: unknown tool {name!r}"
    except (SandboxError, FileNotFoundError, ValueError, TypeError, json.JSONDecodeError) as exc:
        return f"Tool error ({type(exc).__name__}): {exc}"


def _build_initial_messages(task: Task) -> list[dict[str, Any]]:
    scope_desc = ", ".join(task.scope) if task.scope else "(entire target)"
    user_prompt = (
        f"Review task `{task.id}` targeting `{task.target}`.\n"
        f"Scope: {scope_desc}\n\n"
        "Inspect the code using the provided tools, then call `submit_findings` "
        "with all verified vulnerabilities."
    )
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user_prompt},
    ]


def _append_assistant_message(messages: list[dict[str, Any]], resp: LLMResponse) -> None:
    msg: dict[str, Any] = {"role": "assistant", "content": resp.text}
    if resp.tool_calls:
        msg["tool_calls"] = resp.tool_calls
    messages.append(msg)


def _extract_submitted_findings(resp: LLMResponse) -> ParseResult | None:
    """If `submit_findings` was called, parse its `findings` argument."""
    for tc in resp.tool_calls:
        if tc.get("name") == "submit_findings":
            args = tc.get("args") or {}
            raw_findings = args.get("findings")
            return parse_findings(json.dumps(raw_findings))
    return None


def _write_trace_step(
    trace_path: Path,
    *,
    step: int,
    resp: LLMResponse,
    tool_results: list[dict[str, Any]],
) -> None:
    truncated_results = [
        {
            "tool_call_id": item.get("tool_call_id"),
            "name": item.get("name"),
            "result": _truncate_text(str(item.get("result", ""))),
        }
        for item in tool_results
    ]
    record = {
        "step": step,
        "text": resp.text,
        "tool_calls": resp.tool_calls,
        "tool_results": truncated_results,
        "tokens": {
            "input": resp.input_tokens,
            "output": resp.output_tokens,
            "total": resp.input_tokens + resp.output_tokens,
        },
        "latency_s": resp.latency_s,
    }
    with trace_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=True) + "\n")


def run_agent(
    task: Task,
    client: LLMClient,
    config: AgentConfig | None = None,
) -> RunResult:
    """Run the security review agent loop for `task` using `client`."""
    cfg = config or AgentConfig()
    repo_root = (
        Path(cfg.repo_root).resolve()
        if cfg.repo_root is not None
        else Path(__file__).resolve().parent.parent
    )
    target_path = Path(task.target)
    if not target_path.is_absolute():
        target_path = repo_root / target_path

    sandbox = Sandbox(target_path, scope=task.scope)

    traces_dir = (
        Path(cfg.traces_dir)
        if cfg.traces_dir is not None
        else repo_root / "results" / "traces"
    )
    traces_dir.mkdir(parents=True, exist_ok=True)
    run_id = cfg.run_id or f"{task.id}_{int(time.time())}_{uuid4().hex[:8]}"
    trace_path = traces_dir / f"{run_id}.jsonl"
    if trace_path.exists():
        trace_path.unlink()

    tools = [*TOOL_SPECS, SUBMIT_FINDINGS_SPEC]
    messages = _build_initial_messages(task)

    start_time = time.perf_counter()
    steps = 0
    total_tokens = 0
    total_cost = 0.0
    findings: list[Finding] = []
    stop_reason = "max_steps"

    recent_signatures: list[tuple[str, str]] = []
    warned_repeat = False
    retried_bad_json = False

    def _call_model() -> LLMResponse:
        nonlocal steps, total_tokens, total_cost
        resp = client.chat(messages, tools=tools, temperature=cfg.temperature)
        steps += 1
        total_tokens += resp.input_tokens + resp.output_tokens
        total_cost += resp.cost_usd
        return resp

    while steps < cfg.max_steps:
        resp = _call_model()
        _append_assistant_message(messages, resp)

        if total_tokens > cfg.max_tokens_total:
            _write_trace_step(trace_path, step=steps, resp=resp, tool_results=[])
            stop_reason = "max_tokens"
            break

        submitted = _extract_submitted_findings(resp)
        if submitted is not None:
            _write_trace_step(trace_path, step=steps, resp=resp, tool_results=[])
            if not submitted.bad_json:
                findings = submitted.findings
                stop_reason = "submitted"
                break
            if not retried_bad_json:
                retried_bad_json = True
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            "Your `submit_findings` payload was not valid JSON matching the schema. "
                            "Retry once and call `submit_findings` with a valid list of findings."
                        ),
                    }
                )
                continue
            stop_reason = "bad_json"
            break

        if not resp.tool_calls:
            parsed_text = parse_findings(resp.text)
            _write_trace_step(trace_path, step=steps, resp=resp, tool_results=[])
            if not parsed_text.bad_json:
                findings = parsed_text.findings
                stop_reason = "submitted"
                break
            if not retried_bad_json:
                retried_bad_json = True
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            "Your reply was not valid JSON and did not call a tool. "
                            "Please call `submit_findings` (or reply with valid JSON findings)."
                        ),
                    }
                )
                continue
            stop_reason = "bad_json"
            break

        tool_results: list[dict[str, Any]] = []
        repeat_triggered = False
        for idx, tc in enumerate(resp.tool_calls):
            tc_id = str(tc.get("id") or f"call_{steps}_{idx}")
            name = str(tc.get("name") or "")
            args = tc.get("args") if isinstance(tc.get("args"), dict) else {}

            recent_signatures.append(_call_signature(name, args))
            if (
                cfg.repeat_window > 0
                and len(recent_signatures) >= cfg.repeat_window
                and len(set(recent_signatures[-cfg.repeat_window :])) == 1
            ):
                repeat_triggered = True

            result_str = _execute_tool(sandbox, name, args)
            tool_results.append(
                {
                    "tool_call_id": tc_id,
                    "name": name,
                    "result": result_str,
                }
            )
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": tc_id,
                    "name": name,
                    "content": result_str,
                }
            )

        _write_trace_step(trace_path, step=steps, resp=resp, tool_results=tool_results)

        if repeat_triggered:
            if not warned_repeat:
                warned_repeat = True
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            f"Warning: you called the same tool with near-identical arguments "
                            f"{cfg.repeat_window} times in a row. Inspect different code or "
                            "call `submit_findings` now."
                        ),
                    }
                )
            else:
                stop_reason = "repeat_detected"
                break

        if steps >= cfg.max_steps:
            messages.append(
                {
                    "role": "user",
                    "content": (
                        "Step limit reached. Call `submit_findings` now with the findings "
                        "you have so far."
                    ),
                }
            )
            final_resp = _call_model()
            _append_assistant_message(messages, final_resp)
            _write_trace_step(trace_path, step=steps, resp=final_resp, tool_results=[])

            final_submitted = _extract_submitted_findings(final_resp)
            if final_submitted is not None and not final_submitted.bad_json:
                findings = final_submitted.findings
            else:
                final_parsed = parse_findings(final_resp.text)
                if not final_parsed.bad_json:
                    findings = final_parsed.findings
            stop_reason = "max_steps"
            break

    return RunResult(
        findings=findings,
        stop_reason=stop_reason,
        steps=steps,
        tokens=total_tokens,
        latency_s=time.perf_counter() - start_time,
        cost=total_cost,
        trace_path=trace_path,
    )
