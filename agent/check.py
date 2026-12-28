"""Checker agent for V4C and V4D: try to disprove each non-OSV finding.

In V4D, a finding is dropped only if a second opinion agrees with the checker.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from agent.llm import LLMClient, LLMResponse
from agent.loop import _append_assistant_message, _execute_tool, _write_trace_step
from agent.prompts import (
    CHECKER_SYSTEM_PROMPT,
    SECOND_OPINION_SYSTEM_PROMPT,
    SUBMIT_SECOND_OPINION_SPEC,
    SUBMIT_VERDICT_SPEC,
)
from agent.schema import Finding
from agent.split import build_file_user_prompt
from agent.tools import Sandbox, SandboxError, TOOL_SPECS
from agent.verify import verify

CHECKER_MAX_STEPS = 5
CHECKER_MAX_TOKENS_TOTAL = 150000
VALID_VERDICTS = frozenset({"false", "real", "unsure"})
SECOND_OPINION_VERDICTS = ("agree", "disagree", "unsure")

CHECKER_TOOLS: list[dict[str, Any]] = [
    spec for spec in TOOL_SPECS if spec.get("name") != "check_dependencies"
]


@dataclass
class _SingleCheckOutcome:
    kept: bool
    record: dict[str, Any]
    steps: int = 0
    tokens: int = 0
    latency_s: float = 0.0
    cost: float = 0.0


@dataclass
class CheckResult:
    """Aggregated outcome of running the checker agent across non-OSV findings."""

    kept_findings: list[Finding] = field(default_factory=list)
    records: list[dict[str, Any]] = field(default_factory=list)
    steps: int = 0
    tokens: int = 0
    latency_s: float = 0.0
    cost: float = 0.0
    partial: bool = False


def build_checker_user_prompt(finding: Finding, lines: list[str]) -> str:
    """Format a finding as JSON followed by the numbered file it points to."""
    finding_json = json.dumps(finding.model_dump(), indent=2)
    file_block = build_file_user_prompt(finding.file, lines)
    return f"Finding to check:\n```json\n{finding_json}\n```\n\n{file_block}"


def _read_lines(sandbox: Sandbox, rel_path: str) -> list[str]:
    text = sandbox.resolve_path(rel_path).read_text(encoding="utf-8", errors="replace")
    return text.splitlines()


def build_second_opinion_user_prompt(
    finding: Finding,
    reason: str,
    evidence: dict[str, Any],
    sandbox: Sandbox,
) -> str:
    """Format the finding, the checker's claim and the numbered files they point to."""
    finding_json = json.dumps(finding.model_dump(), indent=2)
    claim_json = json.dumps({"reason": reason, **evidence}, indent=2)
    parts = [
        f"Reported finding:\n```json\n{finding_json}\n```",
        f"The checker's reason and quoted evidence:\n```json\n{claim_json}\n```",
        build_file_user_prompt(finding.file, _read_lines(sandbox, finding.file)),
    ]
    evidence_file = str(evidence["file"])
    if sandbox.resolve_path(evidence_file) != sandbox.resolve_path(finding.file):
        parts.append(build_file_user_prompt(evidence_file, _read_lines(sandbox, evidence_file)))
    return "\n\n".join(parts)


def _parse_second_opinion(resp: LLMResponse) -> dict[str, Any]:
    """Return attack, stopped_by and verdict. The verdict is None if the reply is unusable."""
    tc = _find_tool_call(resp, "submit_second_opinion")
    return _clean_opinion(tc.get("args") if tc is not None else None)


def _clean_opinion(args: Any) -> dict[str, Any]:
    if not isinstance(args, dict):
        return {"attack": None, "stopped_by": None, "verdict": None}
    opinion = {k: args.get(k) for k in ("attack", "stopped_by", "verdict")}
    explained = all(
        isinstance(opinion[k], str) and opinion[k].strip() for k in ("attack", "stopped_by")
    )
    if not explained or opinion["verdict"] not in SECOND_OPINION_VERDICTS:
        opinion["verdict"] = None
    return opinion


def _find_tool_call(resp: LLMResponse, name: str) -> dict[str, Any] | None:
    for tc in resp.tool_calls:
        if tc.get("name") == name:
            return tc
    return None


def _extract_evidence_dict(args: dict[str, Any]) -> dict[str, Any] | None:
    keys = ("file", "line_start", "line_end", "evidence")
    if not any(k in args for k in keys):
        return None
    return {k: args.get(k) for k in keys}


def _validate_false_evidence(
    original: Finding,
    args: dict[str, Any],
    sandbox: Sandbox,
) -> tuple[bool, str]:
    ev_file = args.get("file")
    line_start = args.get("line_start")
    line_end = args.get("line_end")
    ev_text = args.get("evidence")

    if isinstance(line_start, bool) or not isinstance(line_start, int):
        return False, "line_start must be an integer >= 1"
    if isinstance(line_end, bool) or not isinstance(line_end, int):
        return False, "line_end must be an integer >= 1"

    try:
        evidence_finding = Finding(
            vuln_class=original.vuln_class,
            file=ev_file,
            line_start=line_start,
            line_end=line_end,
            evidence=ev_text,
            severity=original.severity,
            explanation=original.explanation,
        )
    except ValidationError as exc:
        msg = exc.errors()[0]["msg"] if exc.errors() else str(exc)
        return False, f"Invalid evidence: {msg}"

    vres = verify(evidence_finding, sandbox)
    if not vres.ok:
        return False, f"Evidence failed {vres.failed_check}: {vres.reason}"
    return True, ""


def check_finding(
    finding: Finding,
    sandbox: Sandbox,
    client: LLMClient,
    *,
    temperature: float = 0.0,
    max_steps: int = CHECKER_MAX_STEPS,
    trace_path: Path | None = None,
    second_opinion: bool = False,
) -> _SingleCheckOutcome:
    """Check one finding in an isolated conversation; keep by default.

    With `second_opinion`, a finding is dropped only if a fresh reviewer agrees.
    """
    try:
        resolved = sandbox.resolve_path(finding.file)
        if not resolved.is_file():
            raise FileNotFoundError(f"File not found: {finding.file!r}")
        lines = resolved.read_text(encoding="utf-8", errors="replace").splitlines()
    except (SandboxError, OSError) as exc:
        return _SingleCheckOutcome(
            kept=True,
            record={
                "finding": finding.model_dump(),
                "verdict": None,
                "reason": f"Could not read cited file {finding.file!r}: {exc}",
                "evidence": None,
                "kept": True,
                "steps": 0,
                "tokens": 0,
                "latency_s": 0.0,
                "cost": 0.0,
            },
        )

    if trace_path is not None:
        trace_path.parent.mkdir(parents=True, exist_ok=True)
        if trace_path.exists():
            trace_path.unlink()

    messages: list[dict[str, Any]] = [
        {"role": "system", "content": CHECKER_SYSTEM_PROMPT},
        {"role": "user", "content": build_checker_user_prompt(finding, lines)},
    ]

    steps = 0
    tokens = 0
    latency_s = 0.0
    cost = 0.0

    def _finish(
        *,
        kept: bool,
        verdict: str | None,
        reason: str,
        evidence: dict[str, Any] | None = None,
        verify_error: str | None = None,
        opinion: dict[str, Any] | None = None,
    ) -> _SingleCheckOutcome:
        rec: dict[str, Any] = {
            "finding": finding.model_dump(),
            "verdict": verdict,
            "reason": reason,
            "evidence": evidence,
            "kept": kept,
            "steps": steps,
            "tokens": tokens,
            "latency_s": latency_s,
            "cost": cost,
        }
        if verify_error is not None:
            rec["verify_error"] = verify_error
        if opinion is not None:
            rec["second_opinion"] = opinion
        return _SingleCheckOutcome(
            kept=kept,
            record=rec,
            steps=steps,
            tokens=tokens,
            latency_s=latency_s,
            cost=cost,
        )

    for step in range(1, max_steps + 1):
        is_final = step == max_steps
        if is_final and step > 1:
            messages.append(
                {
                    "role": "user",
                    "content": "Final step: call `submit_verdict` now with your verdict.",
                }
            )
        call_tools = (
            [SUBMIT_VERDICT_SPEC]
            if is_final
            else [*CHECKER_TOOLS, SUBMIT_VERDICT_SPEC]
        )
        # Let DailyLimitError and other API errors propagate, as in V4B.
        resp = client.chat(
            messages,
            tools=call_tools,
            temperature=temperature,
        )
        steps += 1
        tokens += resp.input_tokens + resp.output_tokens
        latency_s += resp.latency_s
        cost += resp.cost_usd
        _append_assistant_message(messages, resp)

        verdict_tc = _find_tool_call(resp, "submit_verdict")
        if verdict_tc is not None:
            if trace_path is not None:
                _write_trace_step(trace_path, step=step, resp=resp, tool_results=[])
            args = verdict_tc.get("args")
            if not isinstance(args, dict):
                return _finish(
                    kept=True,
                    verdict=None,
                    reason="Malformed submit_verdict arguments",
                )
            raw_verdict = args.get("verdict")
            raw_reason = args.get("reason")
            reason = raw_reason.strip() if isinstance(raw_reason, str) else ""
            evidence_obj = _extract_evidence_dict(args)

            if not isinstance(raw_verdict, str) or raw_verdict not in VALID_VERDICTS:
                return _finish(
                    kept=True,
                    verdict=None,
                    reason=f"Invalid verdict: {raw_verdict!r}",
                    evidence=evidence_obj,
                )

            if raw_verdict == "false":
                if not reason:
                    return _finish(
                        kept=True,
                        verdict="false",
                        reason="Missing reason for false verdict",
                        evidence=evidence_obj,
                    )
                ok, err = _validate_false_evidence(finding, args, sandbox)
                if ok:
                    opinion: dict[str, Any] | None = None
                    if second_opinion:
                        op_resp = client.chat(
                            [
                                {"role": "system", "content": SECOND_OPINION_SYSTEM_PROMPT},
                                {
                                    "role": "user",
                                    "content": build_second_opinion_user_prompt(
                                        finding, reason, evidence_obj or {}, sandbox
                                    ),
                                },
                            ],
                            tools=[SUBMIT_SECOND_OPINION_SPEC],
                            temperature=temperature,
                        )
                        steps += 1
                        tokens += op_resp.input_tokens + op_resp.output_tokens
                        latency_s += op_resp.latency_s
                        cost += op_resp.cost_usd
                        if trace_path is not None:
                            _write_trace_step(trace_path, step=steps, resp=op_resp, tool_results=[])
                        opinion = _parse_second_opinion(op_resp)
                    return _finish(
                        kept=opinion is not None and opinion["verdict"] != "agree",
                        verdict="false",
                        reason=reason,
                        evidence=evidence_obj,
                        opinion=opinion,
                    )
                return _finish(
                    kept=True,
                    verdict="false",
                    reason=reason,
                    evidence=evidence_obj,
                    verify_error=err,
                )

            return _finish(
                kept=True,
                verdict=raw_verdict,
                reason=reason,
                evidence=evidence_obj,
            )

        if not resp.tool_calls:
            if trace_path is not None:
                _write_trace_step(trace_path, step=step, resp=resp, tool_results=[])
            return _finish(
                kept=True,
                verdict=None,
                reason="Model did not call a tool or submit_verdict",
            )

        if is_final:
            if trace_path is not None:
                _write_trace_step(trace_path, step=step, resp=resp, tool_results=[])
            return _finish(
                kept=True,
                verdict=None,
                reason="No submit_verdict call on final step",
            )

        tool_results: list[dict[str, Any]] = []
        for idx, tc in enumerate(resp.tool_calls):
            tc_id = str(tc.get("id") or f"call_{step}_{idx}")
            name = str(tc.get("name") or "")
            args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
            if name == "check_dependencies":
                result_str = f"Tool error: tool {name!r} is not available"
            else:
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

        if trace_path is not None:
            _write_trace_step(trace_path, step=step, resp=resp, tool_results=tool_results)

    return _finish(
        kept=True,
        verdict=None,
        reason="No verdict submitted within step limit",
    )


def check_findings(
    findings: list[Finding],
    sandbox: Sandbox,
    client: LLMClient,
    *,
    temperature: float = 0.0,
    max_steps: int = CHECKER_MAX_STEPS,
    max_tokens_total: int = CHECKER_MAX_TOKENS_TOTAL,
    trace_dir: Path | None = None,
    second_opinion: bool = False,
) -> CheckResult:
    """Run the checker agent on each finding until done or the token cap is reached."""
    result = CheckResult()

    for idx, finding in enumerate(findings):
        if result.tokens >= max_tokens_total:
            for remaining in findings[idx:]:
                result.kept_findings.append(remaining)
                result.records.append(
                    {
                        "finding": remaining.model_dump(),
                        "verdict": None,
                        "reason": "Skipped: checker token limit reached",
                        "evidence": None,
                        "kept": True,
                        "steps": 0,
                        "tokens": 0,
                        "latency_s": 0.0,
                        "cost": 0.0,
                    }
                )
            result.partial = True
            break

        finding_trace = (
            trace_dir / f"finding_{idx}.jsonl" if trace_dir is not None else None
        )
        outcome = check_finding(
            finding,
            sandbox,
            client,
            temperature=temperature,
            max_steps=max_steps,
            trace_path=finding_trace,
            second_opinion=second_opinion,
        )
        if outcome.kept:
            result.kept_findings.append(finding)
        result.records.append(outcome.record)
        result.steps += outcome.steps
        result.tokens += outcome.tokens
        result.latency_s += outcome.latency_s
        result.cost += outcome.cost

    return result
