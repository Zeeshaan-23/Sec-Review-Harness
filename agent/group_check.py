"""Grouped checker for V5A and V5B: judge several findings in one conversation.

V4D checked one finding at a time and sent the same files again and again. Here, findings
from the same or neighbouring files share one conversation. The rules for crossing a
finding off are the same as in V4D: a real quote, and a second opinion that agrees.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any

from agent.check import (
    CHECKER_TOOLS,
    VALID_VERDICTS,
    CheckResult,
    _clean_opinion,
    _extract_evidence_dict,
    _find_tool_call,
    _read_lines,
    _validate_false_evidence,
)
from agent.llm import LLMClient, LLMResponse
from agent.loop import _append_assistant_message, _execute_tool, _write_trace_step
from agent.prompts import (
    APP_MAP_NOTE,
    GROUP_CHECKER_SYSTEM_PROMPT,
    GROUP_SECOND_OPINION_SYSTEM_PROMPT,
    SUBMIT_SECOND_OPINIONS_SPEC,
    SUBMIT_VERDICTS_SPEC,
)
from agent.schema import Finding
from agent.split import build_file_user_prompt
from agent.tools import Sandbox, SandboxError

GROUP_MAX_FINDINGS = 8
GROUP_MAX_LINES = 600
GROUP_MAX_STEPS = 3
# The limit grows with the number of findings, so a bigger app gets a bigger budget.
MIN_TOKEN_LIMIT = 40000
TOKEN_LIMIT_PER_FINDING = 5000


@dataclass
class _Group:
    items: list[tuple[int, Finding]] = field(default_factory=list)
    files: dict[str, list[str]] = field(default_factory=dict)

    @property
    def line_count(self) -> int:
        return sum(len(lines) for lines in self.files.values())


def group_findings(
    findings: list[Finding], sandbox: Sandbox
) -> tuple[list[_Group], dict[int, str]]:
    """Pack findings into groups by file. Also return findings whose file can't be read."""
    unreadable: dict[int, str] = {}
    by_file: dict[str, list[tuple[int, Finding]]] = {}
    lines_of: dict[str, list[str]] = {}
    for idx, finding in enumerate(findings):
        rel = finding.file.replace("\\", "/")
        if rel not in lines_of:
            try:
                lines_of[rel] = _read_lines(sandbox, rel)
            except (SandboxError, OSError) as exc:
                unreadable[idx] = f"Could not read cited file {finding.file!r}: {exc}"
                continue
        by_file.setdefault(rel, []).append((idx, finding))

    groups: list[_Group] = []
    current = _Group()
    for rel in sorted(by_file):
        for item in by_file[rel]:
            extra = 0 if rel in current.files else len(lines_of[rel])
            too_big = current.items and (
                len(current.items) >= GROUP_MAX_FINDINGS
                or current.line_count + extra > GROUP_MAX_LINES
            )
            if too_big and extra or len(current.items) >= GROUP_MAX_FINDINGS:
                groups.append(current)
                current = _Group()
            current.files.setdefault(rel, lines_of[rel])
            current.items.append(item)
    if current.items:
        groups.append(current)
    return groups, unreadable


def _files_block(files: dict[str, list[str]]) -> str:
    return "\n\n".join(build_file_user_prompt(rel, lines) for rel, lines in files.items())


def build_group_user_prompt(group: _Group, app_map: str) -> str:
    """Format the app map (if any), the numbered files and the findings to judge."""
    listed = [{"id": idx, **finding.model_dump()} for idx, finding in group.items]
    parts = [f"{APP_MAP_NOTE}\n\n{app_map}"] if app_map else []
    parts.append(_files_block(group.files))
    parts.append(f"Findings to check:\n```json\n{json.dumps(listed, indent=1)}\n```")
    return "\n\n".join(parts)


def build_group_opinion_prompt(
    claims: list[tuple[int, Finding, str, dict[str, Any]]], sandbox: Sandbox
) -> str:
    """Format the files, then each finding with the checker's reason and quoted code."""
    files: dict[str, list[str]] = {}
    listed: list[dict[str, Any]] = []
    for idx, finding, reason, evidence in claims:
        for path in (finding.file, str(evidence["file"])):
            rel = path.replace("\\", "/")
            if rel not in files:
                files[rel] = _read_lines(sandbox, rel)
        listed.append(
            {
                "id": idx,
                "finding": finding.model_dump(),
                "checker_claim": {"reason": reason, **evidence},
            }
        )
    return (
        f"{_files_block(files)}\n\n"
        f"Findings and the checker's claims:\n```json\n{json.dumps(listed, indent=1)}\n```"
    )


def _entries_by_id(resp: LLMResponse, tool: str, key: str) -> dict[int, dict[str, Any]]:
    """Return the first entry given for each finding id, ignoring malformed ones."""
    tc = _find_tool_call(resp, tool)
    args = tc.get("args") if tc is not None else None
    raw = args.get(key) if isinstance(args, dict) else None
    entries: dict[int, dict[str, Any]] = {}
    for entry in raw if isinstance(raw, list) else []:
        entry_id = entry.get("id") if isinstance(entry, dict) else None
        if isinstance(entry_id, int) and not isinstance(entry_id, bool):
            entries.setdefault(entry_id, entry)
    return entries


def _add_usage(result: CheckResult, resp: LLMResponse) -> None:
    result.steps += 1
    result.tokens += resp.input_tokens + resp.output_tokens
    result.latency_s += resp.latency_s
    result.cost += resp.cost_usd


def _ask_for_verdicts(
    group: _Group,
    sandbox: Sandbox,
    client: LLMClient,
    result: CheckResult,
    *,
    app_map: str,
    temperature: float,
    trace_path: Path | None,
) -> dict[int, dict[str, Any]]:
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": GROUP_CHECKER_SYSTEM_PROMPT},
        {"role": "user", "content": build_group_user_prompt(group, app_map)},
    ]
    for step in range(1, GROUP_MAX_STEPS + 1):
        is_final = step == GROUP_MAX_STEPS
        if is_final:
            messages.append(
                {
                    "role": "user",
                    "content": "Final step: call `submit_verdicts` now with a verdict for every finding id.",
                }
            )
        tools = [SUBMIT_VERDICTS_SPEC] if is_final else [*CHECKER_TOOLS, SUBMIT_VERDICTS_SPEC]
        # Let DailyLimitError and other API errors propagate, as in V4B.
        resp = client.chat(messages, tools=tools, temperature=temperature)
        _add_usage(result, resp)
        _append_assistant_message(messages, resp)

        done = is_final or not resp.tool_calls or _find_tool_call(resp, "submit_verdicts")
        tool_results: list[dict[str, Any]] = []
        if not done:
            for idx, tc in enumerate(resp.tool_calls):
                name = str(tc.get("name") or "")
                args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
                if name == "check_dependencies":
                    text = f"Tool error: tool {name!r} is not available"
                else:
                    text = _execute_tool(sandbox, name, args)
                call_id = str(tc.get("id") or f"call_{step}_{idx}")
                tool_results.append({"tool_call_id": call_id, "name": name, "result": text})
                messages.append(
                    {"role": "tool", "tool_call_id": call_id, "name": name, "content": text}
                )
        if trace_path is not None:
            _write_trace_step(trace_path, step=step, resp=resp, tool_results=tool_results)
        if done:
            return _entries_by_id(resp, "submit_verdicts", "verdicts")
    return {}


def _check_group(
    group: _Group,
    sandbox: Sandbox,
    client: LLMClient,
    result: CheckResult,
    *,
    app_map: str,
    temperature: float,
    trace_path: Path | None,
) -> dict[int, dict[str, Any]]:
    """Return one record per finding index. Every finding is kept by default."""
    verdicts = _ask_for_verdicts(
        group,
        sandbox,
        client,
        result,
        app_map=app_map,
        temperature=temperature,
        trace_path=trace_path,
    )

    records: dict[int, dict[str, Any]] = {}
    claims: list[tuple[int, Finding, str, dict[str, Any]]] = []
    for idx, finding in group.items:
        entry = verdicts.get(idx, {})
        verdict = entry.get("verdict")
        raw_reason = entry.get("reason")
        reason = raw_reason.strip() if isinstance(raw_reason, str) else ""
        record: dict[str, Any] = {
            "finding": finding.model_dump(),
            "verdict": verdict if isinstance(verdict, str) and verdict in VALID_VERDICTS else None,
            "reason": reason or "No usable verdict for this finding",
            "evidence": _extract_evidence_dict(entry),
            "kept": True,
        }
        records[idx] = record
        if record["verdict"] != "false":
            continue
        if not reason:
            record["reason"] = "Missing reason for false verdict"
            continue
        ok, error = _validate_false_evidence(finding, entry, sandbox)
        if ok:
            claims.append((idx, finding, reason, record["evidence"]))
        else:
            record["verify_error"] = error

    if not claims:
        return records

    resp = client.chat(
        [
            {"role": "system", "content": GROUP_SECOND_OPINION_SYSTEM_PROMPT},
            {"role": "user", "content": build_group_opinion_prompt(claims, sandbox)},
        ],
        tools=[SUBMIT_SECOND_OPINIONS_SPEC],
        temperature=temperature,
    )
    _add_usage(result, resp)
    if trace_path is not None:
        _write_trace_step(trace_path, step=GROUP_MAX_STEPS + 1, resp=resp, tool_results=[])
    opinions = _entries_by_id(resp, "submit_second_opinions", "opinions")
    for idx, _finding, _reason, _evidence in claims:
        opinion = _clean_opinion(opinions.get(idx))
        records[idx]["second_opinion"] = opinion
        records[idx]["kept"] = opinion["verdict"] != "agree"
    return records


def check_findings_grouped(
    findings: list[Finding],
    sandbox: Sandbox,
    client: LLMClient,
    *,
    app_map: str = "",
    temperature: float = 0.0,
    trace_dir: Path | None = None,
) -> CheckResult:
    """Check findings group by group. Order of the kept findings is unchanged."""
    result = CheckResult()
    token_limit = max(MIN_TOKEN_LIMIT, TOKEN_LIMIT_PER_FINDING * len(findings))
    groups, unreadable = group_findings(findings, sandbox)
    records: dict[int, dict[str, Any]] = {
        idx: {
            "finding": findings[idx].model_dump(),
            "verdict": None,
            "reason": reason,
            "evidence": None,
            "kept": True,
        }
        for idx, reason in unreadable.items()
    }

    for number, group in enumerate(groups):
        if result.tokens >= token_limit:
            result.partial = True
            for idx, finding in group.items:
                records[idx] = {
                    "finding": finding.model_dump(),
                    "verdict": None,
                    "reason": "Skipped: checker token limit reached",
                    "evidence": None,
                    "kept": True,
                }
            continue
        trace_path = None
        if trace_dir is not None:
            trace_dir.mkdir(parents=True, exist_ok=True)
            trace_path = trace_dir / f"group_{number}.jsonl"
            trace_path.unlink(missing_ok=True)
        records.update(
            _check_group(
                group,
                sandbox,
                client,
                result,
                app_map=app_map,
                temperature=temperature,
                trace_path=trace_path,
            )
        )

    result.records = [records[idx] for idx in range(len(findings))]
    result.kept_findings = [f for idx, f in enumerate(findings) if records[idx]["kept"]]
    return result
