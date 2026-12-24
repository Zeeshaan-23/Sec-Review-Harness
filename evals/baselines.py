"""Baseline comparisons for benchmarking agent review performance."""

from __future__ import annotations

import json
from pathlib import Path
import time
from uuid import uuid4

from agent.llm import LLMClient
from agent.loop import AgentConfig, RunResult
from agent.prompts import RAW_SYSTEM_PROMPT
from agent.schema import Task, parse_findings
from agent.tools import Sandbox, _iter_scoped_files
from agent.verify import verify

LOCK_FILE_NAMES = frozenset(
    {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "pipfile.lock",
        "uv.lock",
        "composer.lock",
        "gemfile.lock",
        "cargo.lock",
    }
)


def _is_lock_file(path: Path) -> bool:
    name = path.name.lower()
    return name in LOCK_FILE_NAMES or name.endswith(".lock")


def _collect_source_bundle(sandbox: Sandbox) -> str:
    """Read all non-lock, non-binary scoped files in full using `12| code` formatting."""
    sections: list[str] = []
    for rel_posix, file_path in _iter_scoped_files(sandbox):
        if _is_lock_file(file_path):
            continue
        raw_bytes = file_path.read_bytes()
        if b"\x00" in raw_bytes:
            continue
        text = raw_bytes.decode("utf-8", errors="replace")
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
