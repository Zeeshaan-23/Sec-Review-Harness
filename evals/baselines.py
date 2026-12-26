"""Baseline comparisons for benchmarking agent review performance."""

from __future__ import annotations

import json
from pathlib import Path
import time
from typing import Any
from uuid import uuid4

from agent.llm import LLMClient
from agent.loop import AgentConfig, RunResult
from agent.prompts import RAW_SYSTEM_PROMPT
from agent.schema import Finding, Task, parse_findings
from agent.split import (
    SPLIT_MAX_TOKENS_TOTAL,
    build_file_user_prompt,
    collect_reviewable_files,
    merge_findings,
    safe_file_trace_id,
    write_split_summary,
)
from agent.tools import Sandbox, _iter_scoped_files
from agent.verify import verify


def _collect_source_bundle(sandbox: Sandbox) -> str:
    """Read all sandbox-visible scoped files in full using `12| code` formatting."""
    sections: list[str] = []
    for rel_posix, file_path in _iter_scoped_files(sandbox):
        text = file_path.read_text(encoding="utf-8", errors="replace")
        numbered = "\n".join(
            f"{lineno}| {line}"
            for lineno, line in enumerate(text.splitlines(), start=1)
        )
        sections.append(f"=== {rel_posix} ===\n{numbered}")
    return "\n\n".join(sections)


def run_raw(
    task: Task,
    client: LLMClient,
    config: AgentConfig | None = None,
) -> RunResult:
    """Run raw single-shot baseline (V0): one call with full scoped files and no tools."""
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

    bundle = _collect_source_bundle(sandbox)
    scope_desc = ", ".join(task.scope) if task.scope else "(entire target)"
    user_prompt = (
        f"Review task `{task.id}` targeting `{task.target}`.\n"
        f"Scope: {scope_desc}\n\n"
        f"{bundle}\n\n"
        "Return only a JSON list of findings matching the schema, or [] if none."
    )
    messages = [
        {"role": "system", "content": RAW_SYSTEM_PROMPT},
        {"role": "user", "content": user_prompt},
    ]

    resp = client.chat(messages, tools=None, temperature=0.0)
    total_tokens = resp.input_tokens + resp.output_tokens

    record = {
        "step": 1,
        "text": resp.text,
        "tool_calls": resp.tool_calls,
        "tool_results": [],
        "tokens": {
            "input": resp.input_tokens,
            "output": resp.output_tokens,
            "total": total_tokens,
        },
        "latency_s": resp.latency_s,
    }
    trace_path.write_text(json.dumps(record, ensure_ascii=True) + "\n", encoding="utf-8")

    parsed = parse_findings(resp.text)
    if parsed.bad_json:
        return RunResult(
            findings=[],
            stop_reason="bad_json",
            steps=1,
            tokens=total_tokens,
            latency_s=resp.latency_s,
            cost=resp.cost_usd,
            fabricated_count=0,
            fabrication_rate=0.0,
            trace_path=trace_path,
        )

    findings = parsed.findings
    fabricated_count = sum(1 for f in findings if not verify(f, sandbox).ok)
    fabrication_rate = fabricated_count / len(findings) if findings else 0.0

    return RunResult(
        findings=findings,
        stop_reason="submitted",
        steps=1,
        tokens=total_tokens,
        latency_s=resp.latency_s,
        cost=resp.cost_usd,
        fabricated_count=fabricated_count,
        fabrication_rate=fabrication_rate,
        trace_path=trace_path,
    )


def run_raw_split(
    task: Task,
    client: LLMClient,
    config: AgentConfig | None = None,
    *,
    system_prompt: str = RAW_SYSTEM_PROMPT,
) -> RunResult:
    """Run raw split-file baseline (V0S): one no-tool call per reviewable file, then merge."""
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
    run_id = cfg.run_id or f"{task.id}_{int(time.time())}_{uuid4().hex[:8]}"
    run_trace_dir = traces_dir / run_id
    run_trace_dir.mkdir(parents=True, exist_ok=True)

    reviewable = collect_reviewable_files(sandbox)

    merged_findings: list[Finding] = []
    file_summaries: list[dict[str, Any]] = []
    unreviewed_files: list[str] = []

    total_steps = 0
    total_tokens = 0
    total_latency_s = 0.0
    total_cost = 0.0
    all_parsed = True

    for idx, (rel_posix, file_path) in enumerate(reviewable):
        if total_tokens >= SPLIT_MAX_TOKENS_TOTAL:
            unreviewed_files = [rp for rp, _ in reviewable[idx:]]
            all_parsed = False
            break

        text = file_path.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": build_file_user_prompt(rel_posix, lines)},
        ]

        resp = client.chat(messages, tools=None, temperature=0.0)
        file_tokens = resp.input_tokens + resp.output_tokens

        total_steps += 1
        total_tokens += file_tokens
        total_latency_s += resp.latency_s
        total_cost += resp.cost_usd

        trace_path = run_trace_dir / f"{safe_file_trace_id(rel_posix)}.jsonl"
        record = {
            "step": 1,
            "text": resp.text,
            "tool_calls": resp.tool_calls,
            "tool_results": [],
            "tokens": {
                "input": resp.input_tokens,
                "output": resp.output_tokens,
                "total": file_tokens,
            },
            "latency_s": resp.latency_s,
        }
        trace_path.write_text(json.dumps(record, ensure_ascii=True) + "\n", encoding="utf-8")

        parsed = parse_findings(resp.text)
        if parsed.bad_json:
            all_parsed = False
            file_summaries.append(
                {
                    "file": rel_posix,
                    "stop_reason": "bad_json",
                    "tokens": file_tokens,
                    "findings_count": 0,
                    "steps": 1,
                    "fabricated": 0,
                }
            )
            continue

        file_findings = parsed.findings
        file_fabricated = sum(1 for f in file_findings if not verify(f, sandbox).ok)
        merge_findings(merged_findings, file_findings)

        file_summaries.append(
            {
                "file": rel_posix,
                "stop_reason": "submitted",
                "tokens": file_tokens,
                "findings_count": len(file_findings),
                "steps": 1,
                "fabricated": file_fabricated,
            }
        )

    fabricated_count = sum(1 for f in merged_findings if not verify(f, sandbox).ok)
    fabrication_rate = fabricated_count / len(merged_findings) if merged_findings else 0.0
    stop_reason = "submitted" if all_parsed else "partial"

    write_split_summary(
        run_trace_dir,
        run_id=run_id,
        task_id=task.id,
        stop_reason=stop_reason,
        file_summaries=file_summaries,
        unreviewed_files=unreviewed_files,
        total_steps=total_steps,
        total_tokens=total_tokens,
        total_latency_s=total_latency_s,
        total_cost=total_cost,
        findings_count=len(merged_findings),
        total_fabricated=fabricated_count,
        fabrication_rate=fabrication_rate,
    )

    return RunResult(
        findings=merged_findings,
        stop_reason=stop_reason,
        steps=total_steps,
        tokens=total_tokens,
        latency_s=total_latency_s,
        cost=total_cost,
        fabricated_count=fabricated_count,
        fabrication_rate=fabrication_rate,
        trace_path=run_trace_dir,
    )
