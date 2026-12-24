"""Split-file review variant (V3): review each file in its own conversation, then merge."""

from __future__ import annotations

import json
from pathlib import Path, PurePosixPath
import time
from typing import Any
from uuid import uuid4

from agent.llm import LLMClient
from agent.loop import AgentConfig, RunResult, _same_bug_overlap, run_agent
from agent.prompts import FILE_SYSTEM_PROMPT
from agent.schema import Finding, Task
from agent.tools import Sandbox, _iter_scoped_files

PER_FILE_MAX_STEPS = 6
PER_FILE_MAX_TOKENS = 15000
SPLIT_MAX_TOKENS_TOTAL = 150000

REVIEWABLE_EXTENSIONS = frozenset(
    {
        # Code
        ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
        ".py", ".pyw",
        ".java", ".kt", ".go", ".rs", ".rb", ".php",
        ".c", ".h", ".cpp", ".hpp", ".cs", ".swift", ".sh", ".sql",
        # Templates
        ".ejs", ".html", ".htm", ".hbs", ".handlebars", ".pug", ".jade",
        ".jinja", ".jinja2", ".j2", ".njk", ".erb", ".jsp", ".twig", ".mustache",
        # Manifest / structured dependency configs
        ".toml", ".yaml", ".yml",
    }
)

REVIEWABLE_MANIFEST_NAMES = frozenset(
    {
        "package.json",
        "requirements.txt",
        "pipfile",
        "composer.json",
        "gemfile",
        "cargo.toml",
        "go.mod",
        "pom.xml",
        "pyproject.toml",
    }
)

SKIPPED_EXTENSIONS = frozenset(
    {
        # Documentation & plain text
        ".md", ".markdown", ".rst", ".txt", ".adoc",
        # Styles
        ".css", ".scss", ".sass", ".less",
        # Images & media
        ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".bmp",
        ".woff", ".woff2", ".ttf", ".eot", ".mp3", ".mp4", ".pdf",
    }
)


def should_review_file(rel_posix: str) -> bool:
    """Return True if a repo-relative path is a code, template, or manifest file to review.

    Based strictly on file category and dotfiles, never on app-specific file names:
    reviews code, templates, and package manifests; skips documentation, plain text,
    styles, images/media, and dotfiles.
    """
    parts = PurePosixPath(rel_posix.replace("\\", "/")).parts
    if not parts:
        return False
    if any(part.startswith(".") for part in parts):
        return False

    lower_name = parts[-1].lower()
    if lower_name in REVIEWABLE_MANIFEST_NAMES:
        return True

    ext = PurePosixPath(lower_name).suffix
    if ext in SKIPPED_EXTENSIONS:
        return False
    return ext in REVIEWABLE_EXTENSIONS


def run_split(
    task: Task,
    client: LLMClient,
    config: AgentConfig | None = None,
) -> RunResult:
    """Run variant V3: review each reviewable scoped file in a fresh agent run, then merge."""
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

    reviewable = [
        (rel_posix, file_path)
        for rel_posix, file_path in _iter_scoped_files(sandbox)
        if should_review_file(rel_posix)
    ]

    merged_findings: list[Finding] = []
    file_summaries: list[dict[str, Any]] = []
    unreviewed_files: list[str] = []

    total_steps = 0
    total_tokens = 0
    total_latency_s = 0.0
    total_cost = 0.0
    total_fabricated = 0
    all_submitted = True

    for idx, (rel_posix, file_path) in enumerate(reviewable):
        if total_tokens >= SPLIT_MAX_TOKENS_TOTAL:
            unreviewed_files = [rp for rp, _ in reviewable[idx:]]
            all_submitted = False
            break

        text = file_path.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        numbered = "\n".join(
            f"{lineno}| {line}"
            for lineno, line in enumerate(lines, start=1)
        )
        # Intentionally omit task.id so the same file produces the same cached request across tasks.
        initial_messages: list[dict[str, Any]] = [
            {"role": "system", "content": FILE_SYSTEM_PROMPT},
            {"role": "user", "content": f"File: `{rel_posix}`\n\n{numbered}"},
        ]

        safe_trace_id = rel_posix.replace("/", "__").replace("\\", "__")
        file_cfg = AgentConfig(
            max_steps=PER_FILE_MAX_STEPS,
            max_tokens_total=PER_FILE_MAX_TOKENS,
            final_answer_ratio=cfg.final_answer_ratio,
            repeat_window=cfg.repeat_window,
            temperature=cfg.temperature,
            use_verifier=cfg.use_verifier,
            repo_root=repo_root,
            traces_dir=run_trace_dir,
            run_id=safe_trace_id,
        )

        # Let DailyLimitError and other API errors propagate to evals/run.py.
        file_res = run_agent(
            task,
            client,
            file_cfg,
            initial_messages=initial_messages,
            preloaded_files={rel_posix: len(lines)},
        )

        total_steps += file_res.steps
        total_tokens += file_res.tokens
        total_latency_s += file_res.latency_s
        total_cost += file_res.cost
        total_fabricated += file_res.fabricated_count
        if file_res.stop_reason != "submitted":
            all_submitted = False

        # Merge across reviews (keep first on overlap), never merging within the same review.
        new_to_add = [
            finding
            for finding in file_res.findings
            if not any(_same_bug_overlap(existing, finding) for existing in merged_findings)
        ]
        merged_findings.extend(new_to_add)

        file_summaries.append(
            {
                "file": rel_posix,
                "stop_reason": file_res.stop_reason,
                "tokens": file_res.tokens,
                "findings_count": len(file_res.findings),
                "steps": file_res.steps,
                "fabricated": file_res.fabricated_count,
            }
        )

    total_den = len(merged_findings) + total_fabricated
    fabrication_rate = total_fabricated / total_den if total_den > 0 else 0.0
    stop_reason = "submitted" if all_submitted else "partial"

    summary_payload = {
        "run_id": run_id,
        "task": task.id,
        "stop_reason": stop_reason,
        "files": file_summaries,
        "unreviewed_files": unreviewed_files,
        "totals": {
            "steps": total_steps,
            "tokens": total_tokens,
            "latency_s": total_latency_s,
            "cost": total_cost,
            "findings": len(merged_findings),
            "fabricated": total_fabricated,
            "fabrication_rate": fabrication_rate,
        },
    }
    (run_trace_dir / "summary.json").write_text(
        json.dumps(summary_payload, indent=2),
        encoding="utf-8",
    )

    return RunResult(
        findings=merged_findings,
        stop_reason=stop_reason,
        steps=total_steps,
        tokens=total_tokens,
        latency_s=total_latency_s,
        cost=total_cost,
        fabricated_count=total_fabricated,
        fabrication_rate=fabrication_rate,
        trace_path=run_trace_dir,
    )
