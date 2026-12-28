"""Merge reports of the same bug (V6): one request, no code, and nothing is deleted.

A merged bug keeps every place it was reported at, so the reader can still see them all.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agent.check import CheckResult, _find_tool_call
from agent.llm import LLMClient
from agent.loop import _write_trace_step
from agent.prompts import MERGE_SYSTEM_PROMPT, SUBMIT_GROUPS_SPEC
from agent.schema import Finding, MergedFinding, VulnClass

MAX_EVIDENCE_CHARS = 200


def _may_be_same_bug(a: Finding, b: Finding) -> bool:
    """Return True for the same class anywhere, or any class on overlapping lines."""
    if a.vuln_class == b.vuln_class:
        return True
    return a.file == b.file and a.line_start <= b.line_end and b.line_start <= a.line_end


def _valid_groups(raw: Any, findings: dict[str, Finding]) -> list[list[str]]:
    """Keep known names, use each finding once, and drop members that can't match the first."""
    groups: list[list[str]] = []
    used: set[str] = set()
    for group in raw if isinstance(raw, list) else []:
        names: list[str] = []
        for name in group if isinstance(group, list) else []:
            known = isinstance(name, str) and name in findings and name not in used
            if known and (not names or _may_be_same_bug(findings[names[0]], findings[name])):
                names.append(name)
                used.add(name)
        if len(names) > 1:
            groups.append(names)
        else:
            used.difference_update(names)
    return groups


def merge_repeats(
    findings: list[Finding],
    client: LLMClient,
    *,
    temperature: float = 0.0,
    trace_path: Path | None = None,
) -> tuple[list[Finding], CheckResult]:
    """Return the findings with repeats merged, plus what the request used."""
    usage = CheckResult()
    # Each package is its own fix, and the OSV lookup already reports it once.
    named = {
        f"F{idx + 1}": finding
        for idx, finding in enumerate(findings)
        if finding.vuln_class != VulnClass.VULNERABLE_DEPENDENCY
    }
    if len(named) < 2:
        return findings, usage

    listed = {
        name: {
            "vuln_class": finding.vuln_class.value,
            "place": f"{finding.file}:{finding.line_start}-{finding.line_end}",
            "evidence": finding.evidence[:MAX_EVIDENCE_CHARS],
            "explanation": finding.explanation,
        }
        for name, finding in named.items()
    }
    resp = client.chat(
        [
            {"role": "system", "content": MERGE_SYSTEM_PROMPT},
            {"role": "user", "content": f"Findings:\n```json\n{json.dumps(listed, indent=1)}\n```"},
        ],
        tools=[SUBMIT_GROUPS_SPEC],
        temperature=temperature,
    )
    usage.steps = 1
    usage.tokens = resp.input_tokens + resp.output_tokens
    usage.latency_s = resp.latency_s
    usage.cost = resp.cost_usd
    if trace_path is not None:
        _write_trace_step(trace_path, step=1, resp=resp, tool_results=[])

    tc = _find_tool_call(resp, "submit_groups")
    args = tc.get("args") if tc is not None else None
    groups = _valid_groups(args.get("groups") if isinstance(args, dict) else None, named)
    merged = {
        names[0]: MergedFinding(
            **named[names[0]].model_dump(), repeats=[named[name] for name in names[1:]]
        )
        for names in groups
    }
    repeats = {name for names in groups for name in names[1:]}
    result: list[Finding] = []
    for idx, finding in enumerate(findings):
        name = f"F{idx + 1}"
        if name not in repeats:
            result.append(merged.get(name, finding))
    return result, usage
