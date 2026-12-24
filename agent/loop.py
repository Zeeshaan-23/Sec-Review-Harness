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
from agent.verify import VerifyResult, verify

MAX_TRACE_RESULT_CHARS = 2000


@dataclass
class AgentConfig:
    """Configuration for a single agent run."""

    max_steps: int = 20
    max_tokens_total: int = 60000
    final_answer_ratio: float = 0.75
    repeat_window: int = 3
    temperature: float = 0.0
    use_verifier: bool = True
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
    fabricated_count: int = 0
    fabrication_rate: float = 0.0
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


def _extract_read_range(args: dict[str, Any]) -> tuple[str, int, int] | None:
    """Return normalized (path, start, end) for a read_file call, or None if invalid."""
    raw_path = str(args.get("path", ""))
    norm_path = " ".join(raw_path.strip().split()).replace("\\", "/")
    try:
        start = int(args.get("start", 1))
        end = int(args.get("end", 200))
    except (TypeError, ValueError):
        return None
    if not norm_path or end < start:
        return None
    return (norm_path, start, end)


def _is_overlapping_read(
    read_ranges: dict[str, list[tuple[int, int]]],
    path: str,
    start: int,
    end: int,
) -> bool:
    """Return True if [start, end] overlaps previously read lines in `path` by more than half."""
    existing = read_ranges.get(path)
    if not existing:
        return False
    length = end - start + 1
    overlap = 0
    for r_start, r_end in existing:
        ov_start = max(start, r_start)
        ov_end = min(end, r_end)
        if ov_end >= ov_start:
            overlap += ov_end - ov_start + 1
    return overlap * 2 > length


def _record_read_range(
    read_ranges: dict[str, list[tuple[int, int]]],
    path: str,
    start: int,
    end: int,
) -> None:
    """Merge [start, end] into the sorted, disjoint line ranges recorded for `path`."""
    intervals = sorted([*read_ranges.get(path, []), (start, end)])
    merged: list[tuple[int, int]] = []
    for cur_start, cur_end in intervals:
        if merged and cur_start <= merged[-1][1] + 1:
            prev_start, prev_end = merged[-1]
            merged[-1] = (prev_start, max(prev_end, cur_end))
        else:
            merged.append((cur_start, cur_end))
    read_ranges[path] = merged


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


def _same_bug_overlap(a: Finding, b: Finding) -> bool:
    """Return True if two findings share vuln_class, file, and overlapping line ranges."""
    if a.vuln_class != b.vuln_class:
        return False
    if a.file.replace("\\", "/") != b.file.replace("\\", "/"):
        return False
    return a.line_start <= b.line_end and b.line_start <= a.line_end


def _verify_findings(
    submitted: list[Finding],
    sandbox: Sandbox,
) -> tuple[list[Finding], list[tuple[int, Finding, VerifyResult]]]:
    """Verify each submitted finding against `sandbox`, returning (passed, failed)."""
    verified: list[Finding] = []
    failed: list[tuple[int, Finding, VerifyResult]] = []
    for idx, finding in enumerate(submitted):
        res = verify(finding, sandbox)
        if res.ok:
            verified.append(finding)
        else:
            failed.append((idx, finding, res))
    return verified, failed


def _format_verification_feedback(failed: list[tuple[int, Finding, VerifyResult]]) -> str:
    """Build a concise user message listing failed findings and their reasons."""
    lines = ["Some submitted findings failed verification against the codebase:"]
    for idx, finding, res in failed:
        lines.append(
            f"- Finding #{idx + 1} ({finding.vuln_class.value} in {finding.file}:"
            f"{finding.line_start}-{finding.line_end}) failed `{res.failed_check}`: {res.reason}"
        )
    lines.append(
        "Fix the citations or drop unverified items and call `submit_findings` once more. "
        "Findings that still fail verification will be dropped."
    )
    return "\n".join(lines)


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
    *,
    initial_messages: list[dict[str, Any]] | None = None,
    preloaded_files: dict[str, int] | None = None,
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
    messages = (
        [dict(m) for m in initial_messages]
        if initial_messages is not None
        else _build_initial_messages(task)
    )

    start_time = time.perf_counter()
    steps = 0
    total_tokens = 0
    total_cost = 0.0
    total_latency_s = 0.0
    best_findings: list[Finding] = []
    pending_failed: list[tuple[int, Finding, VerifyResult]] = []
    stop_reason = "max_steps"

    recent_signatures: list[tuple[str, str]] = []
    read_ranges: dict[str, list[tuple[int, int]]] = {}
    if preloaded_files:
        for pre_path, line_count in preloaded_files.items():
            norm_pre = " ".join(str(pre_path).strip().split()).replace("\\", "/")
            if norm_pre and line_count >= 1:
                _record_read_range(read_ranges, norm_pre, 1, int(line_count))
    no_progress_streak = 0
    warned_repeat = False
    retried_bad_json = False
    retried_verify = False
    asked_final_answer = False
    soft_token_limit = int(cfg.max_tokens_total * cfg.final_answer_ratio)

    def _call_model(call_tools: list[dict[str, Any]] | None = None) -> LLMResponse:
        nonlocal steps, total_tokens, total_cost, total_latency_s
        resp = client.chat(
            messages,
            tools=tools if call_tools is None else call_tools,
            temperature=cfg.temperature,
        )
        steps += 1
        total_tokens += resp.input_tokens + resp.output_tokens
        total_cost += resp.cost_usd
        total_latency_s += resp.latency_s
        return resp

    def _append_not_executed_tool_results(resp: LLMResponse) -> list[dict[str, Any]]:
        tool_results: list[dict[str, Any]] = []
        for idx, tc in enumerate(resp.tool_calls):
            tc_id = str(tc.get("id") or f"call_{steps}_{idx}")
            name = str(tc.get("name") or "")
            tool_results.append(
                {
                    "tool_call_id": tc_id,
                    "name": name,
                    "result": "Not executed",
                }
            )
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": tc_id,
                    "name": name,
                    "content": "Not executed",
                }
            )
        return tool_results

    def _request_final_answer(prompt_text: str) -> None:
        """Ask the model once for a final submit_findings call with no citation retry."""
        nonlocal asked_final_answer
        if asked_final_answer:
            return
        asked_final_answer = True
        messages.append({"role": "user", "content": prompt_text})
        final_resp = _call_model(call_tools=[SUBMIT_FINDINGS_SPEC])
        _append_assistant_message(messages, final_resp)
        _write_trace_step(trace_path, step=steps, resp=final_resp, tool_results=[])

        final_submitted = _extract_submitted_findings(final_resp)
        if final_submitted is not None and not final_submitted.bad_json:
            _record_submission(final_submitted.findings)
        elif not final_resp.tool_calls:
            final_parsed = parse_findings(final_resp.text)
            if not final_parsed.bad_json:
                _record_submission(final_parsed.findings)

    def _find_submit_tool_call_id(resp: LLMResponse) -> str | None:
        for idx, tc in enumerate(resp.tool_calls):
            if tc.get("name") == "submit_findings":
                return str(tc.get("id") or f"call_{steps}_{idx}")
        return None

    def _append_rejected_tool_feedback(
        resp: LLMResponse,
        submit_tc_id: str,
        feedback: str,
    ) -> list[dict[str, Any]]:
        tool_results: list[dict[str, Any]] = []
        for idx, tc in enumerate(resp.tool_calls):
            tc_id = str(tc.get("id") or f"call_{steps}_{idx}")
            name = str(tc.get("name") or "")
            content = feedback if tc_id == submit_tc_id else "Not executed"
            tool_results.append(
                {
                    "tool_call_id": tc_id,
                    "name": name,
                    "result": content,
                }
            )
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": tc_id,
                    "name": name,
                    "content": content,
                }
            )
        return tool_results

    def _record_submission(
        submitted_findings: list[Finding],
    ) -> list[tuple[int, Finding, VerifyResult]]:
        """Verify findings, merge passing ones into best_findings, and store failed ones."""
        nonlocal best_findings, pending_failed
        verified, failed = _verify_findings(submitted_findings, sandbox)
        kept_new = verified if cfg.use_verifier else list(submitted_findings)
        kept_earlier = [
            old
            for old in best_findings
            if not any(_same_bug_overlap(old, new) for new in kept_new)
        ]
        best_findings = [*kept_earlier, *kept_new]
        pending_failed = failed
        return failed

    def _handle_verified_submission(
        resp: LLMResponse,
        submitted_findings: list[Finding],
        submit_tc_id: str | None = None,
    ) -> tuple[bool, list[dict[str, Any]]]:
        """Verify submitted findings; return (accepted, tool_results)."""
        nonlocal retried_verify
        failed = _record_submission(submitted_findings)
        if cfg.use_verifier and failed and not retried_verify and steps < cfg.max_steps:
            retried_verify = True
            feedback = _format_verification_feedback(failed)
            if submit_tc_id is not None:
                return False, _append_rejected_tool_feedback(resp, submit_tc_id, feedback)
            messages.append({"role": "user", "content": feedback})
            return False, []

        return True, []

    while steps < cfg.max_steps:
        resp = _call_model()
        _append_assistant_message(messages, resp)

        if total_tokens > cfg.max_tokens_total:
            over_budget_submitted = _extract_submitted_findings(resp)
            if over_budget_submitted is not None:
                _write_trace_step(trace_path, step=steps, resp=resp, tool_results=[])
                if not over_budget_submitted.bad_json:
                    _record_submission(over_budget_submitted.findings)
            elif not resp.tool_calls:
                _write_trace_step(trace_path, step=steps, resp=resp, tool_results=[])
                over_budget_parsed = parse_findings(resp.text)
                if not over_budget_parsed.bad_json:
                    _record_submission(over_budget_parsed.findings)
            else:
                not_exec_results = _append_not_executed_tool_results(resp)
                _write_trace_step(trace_path, step=steps, resp=resp, tool_results=not_exec_results)
                _request_final_answer(
                    "Token limit reached. Call `submit_findings` now with the findings "
                    "you have so far."
                )
            stop_reason = "max_tokens"
            break

        submitted = _extract_submitted_findings(resp)
        if submitted is not None:
            submit_tc_id = _find_submit_tool_call_id(resp)
            if not submitted.bad_json:
                accepted, feedback_results = _handle_verified_submission(
                    resp,
                    submitted.findings,
                    submit_tc_id=submit_tc_id,
                )
                _write_trace_step(trace_path, step=steps, resp=resp, tool_results=feedback_results)
                if accepted:
                    stop_reason = "submitted"
                    break
                continue
            if not retried_bad_json:
                retried_bad_json = True
                feedback = (
                    "Your `submit_findings` payload was not valid JSON matching the schema. "
                    "Retry once and call `submit_findings` with a valid list of findings."
                )
                feedback_results = (
                    _append_rejected_tool_feedback(resp, submit_tc_id, feedback)
                    if submit_tc_id is not None
                    else []
                )
                if submit_tc_id is None:
                    messages.append({"role": "user", "content": feedback})
                _write_trace_step(trace_path, step=steps, resp=resp, tool_results=feedback_results)
                continue
            _write_trace_step(trace_path, step=steps, resp=resp, tool_results=[])
            stop_reason = "bad_json"
            break

        if not resp.tool_calls:
            parsed_text = parse_findings(resp.text)
            _write_trace_step(trace_path, step=steps, resp=resp, tool_results=[])
            if not parsed_text.bad_json:
                accepted, _ = _handle_verified_submission(resp, parsed_text.findings)
                if accepted:
                    stop_reason = "submitted"
                    break
                continue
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

            read_range = _extract_read_range(args) if name == "read_file" else None
            if read_range is not None:
                norm_path, r_start, r_end = read_range
                recent_signatures.clear()
                if _is_overlapping_read(read_ranges, norm_path, r_start, r_end):
                    no_progress_streak += 1
                    if cfg.repeat_window > 0 and no_progress_streak >= cfg.repeat_window:
                        repeat_triggered = True
                else:
                    no_progress_streak = 0
                _record_read_range(read_ranges, norm_path, r_start, r_end)
            else:
                no_progress_streak = 0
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

        if total_tokens >= soft_token_limit:
            _request_final_answer(
                "Token limit reached. Call `submit_findings` now with the findings "
                "you have so far."
            )
            stop_reason = "max_tokens"
            break

        if steps >= cfg.max_steps:
            _request_final_answer(
                "Step limit reached. Call `submit_findings` now with the findings "
                "you have so far."
            )
            stop_reason = "max_steps"
            break

    fabricated_count = len(pending_failed)
    total_considered = (
        len(best_findings) + fabricated_count
        if cfg.use_verifier
        else len(best_findings)
    )
    fabrication_rate = fabricated_count / total_considered if total_considered > 0 else 0.0

    return RunResult(
        findings=best_findings,
        stop_reason=stop_reason,
        steps=steps,
        tokens=total_tokens,
        latency_s=total_latency_s,
        cost=total_cost,
        fabricated_count=fabricated_count,
        fabrication_rate=fabrication_rate,
        trace_path=trace_path,
    )
