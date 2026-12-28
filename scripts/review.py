"""Review any app folder and write a readable report. Your code is only read, never changed.

Usage:
    python scripts/review.py PATH_TO_APP
    python scripts/review.py PATH_TO_APP --quick
"""

from __future__ import annotations

import argparse
from datetime import datetime
import json
from pathlib import Path
import sys
from typing import Any

# Ensure project root is on sys.path when running `python scripts/review.py`.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.deps import run_v4a, run_v5f  # noqa: E402
from agent.llm import PROVIDERS, DailyLimitError, LLMClient, get_client  # noqa: E402
from agent.loop import AgentConfig, RunResult  # noqa: E402
from agent.schema import Finding, MergedFinding, Task  # noqa: E402
from agent.split import collect_reviewable_files  # noqa: E402
from agent.tools import Sandbox  # noqa: E402

REVIEWS_DIR = PROJECT_ROOT / "results" / "reviews"
SEVERITY_ORDER = ("critical", "high", "medium", "low")


def _read_json(path: Path, default: Any) -> Any:
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else default


def _place(finding: dict[str, Any]) -> str:
    start, end = finding["line_start"], finding["line_end"]
    return f"{finding['file']}:{start}" + (f"-{end}" if end != start else "")


def _code_block(text: str) -> str:
    fence = "```"
    while fence in text:
        fence += "`"
    return f"{fence}\n{text}\n{fence}"


def _bug_section(number: int, finding: Finding) -> str:
    title = finding.vuln_class.value.replace("_", " ")
    also_at = ""
    if isinstance(finding, MergedFinding):
        places = ", ".join(f"`{_place(f.model_dump())}`" for f in finding.repeats)
        also_at = f"\n\nAlso reported at: {places}"
    return (
        f"### {number}. {title} ({finding.severity.value})\n\n"
        f"`{_place(finding.model_dump())}`\n\n"
        f"{finding.explanation}\n\n{_code_block(finding.evidence)}{also_at}"
    )


def _gaps(trace_dir: Path) -> list[str]:
    """Say which parts of the review are missing, so a short report isn't read as 'safe'."""
    gaps: list[str] = []
    for folder, search in ((trace_dir, "first"), (trace_dir / "pass2", "second")):
        summary = _read_json(folder / "summary.json", {})
        gaps += [
            f"`{path}` was not read in the {search} search: the token limit was reached."
            for path in summary.get("unreviewed_files", [])
        ]
        gaps += [
            f"The reply about `{item['file']}` in the {search} search could not be read."
            for item in summary.get("files", [])
            if item["stop_reason"] == "bad_json"
        ]
    unchecked = [r for r in _read_json(trace_dir / "checks.json", []) if r["verdict"] is None]
    if unchecked:
        gaps.append(f"The checker gave no verdict on {len(unchecked)} of the possible bugs below.")
    versions = _read_json(trace_dir / "deps_check.json", {}).get("not_checked", [])
    if versions:
        gaps.append(f"{len(versions)} package entries have no exact version, so they were not looked up.")
    return gaps


def build_report(app_name: str, model: str, file_count: int, result: RunResult) -> str:
    """Return the Markdown report for one review."""
    findings = sorted(
        result.findings,
        key=lambda f: (SEVERITY_ORDER.index(f.severity.value), f.file, f.line_start),
    )
    checks = _read_json(result.trace_path / "checks.json", [])
    crossed_off = [record for record in checks if not record["kept"]]
    parts = [
        f"# Security review: {app_name}",
        f"{datetime.now():%Y-%m-%d %H:%M}, {model}, {file_count} files, {result.tokens:,} tokens",
        "This is a list of possible bugs written by an AI model. It can miss bugs and raise "
        "false alarms, so check each one before you change code.",
        f"## Possible bugs ({len(findings)})",
    ]
    parts += [_bug_section(n, f) for n, f in enumerate(findings, start=1)] or ["None found."]
    if crossed_off:
        parts.append(f"## Crossed off the list ({len(crossed_off)})")
        parts.append("The checker and a second opinion agreed that these are not bugs.")
    for record in crossed_off:
        finding, evidence = record["finding"], record["evidence"]
        parts.append(
            f"- **{finding['vuln_class'].replace('_', ' ')}** at `{_place(finding)}`: "
            f"{record['reason']} (proof at `{_place(evidence)}`)"
        )
    gaps = _gaps(result.trace_path)
    if gaps:
        parts.append("## Not covered\n\n" + "\n".join(f"- {gap}" for gap in gaps))
    return "\n\n".join(parts) + "\n"


def review_folder(
    folder: Path, client: LLMClient, *, quick: bool = False, reviews_dir: Path = REVIEWS_DIR
) -> tuple[Path, RunResult]:
    """Review `folder` and return the report path and the raw result."""
    sandbox = Sandbox(folder, scope=[])
    files = collect_reviewable_files(sandbox)
    if not files:
        raise ValueError(f"No code files to review in {folder}")
    run_id = f"{folder.name}_{datetime.now():%Y%m%d_%H%M%S}"
    # Task files only allow repo-relative targets, but a user's app can be anywhere.
    task = Task.model_construct(
        id="review", split="dev", target=str(folder), scope=[], ground_truth=[]
    )
    run = run_v4a if quick else run_v5f
    result = run(
        task,
        client,
        AgentConfig(repo_root=PROJECT_ROOT, traces_dir=reviews_dir / "traces", run_id=run_id),
        snapshot_path=reviews_dir / "osv_snapshot.json",
    )
    report_path = reviews_dir / f"{run_id}.md"
    report_path.write_text(
        build_report(folder.name, client.model, len(files), result), encoding="utf-8"
    )
    return report_path, result


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint to review one folder."""
    parser = argparse.ArgumentParser(description="Review an app folder for security bugs.")
    parser.add_argument("folder", type=Path, help="Folder of the app to review.")
    parser.add_argument(
        "--model", choices=tuple(PROVIDERS), default="gemini-lite", help="Default: gemini-lite."
    )
    parser.add_argument(
        "--quick", action="store_true", help="One search and no checker: cheaper, finds less."
    )
    args = parser.parse_args(argv)

    folder = args.folder.expanduser().resolve()
    if not folder.is_dir():
        print(f"Error: {args.folder} is not a folder.", file=sys.stderr)
        return 1
    client = get_client(args.model)
    if client is None:
        return 1

    print(f"Reviewing {folder.name}. Its code is sent to {client.model}; .env files are left out.")
    try:
        report_path, result = review_folder(
            folder, client, quick=args.quick, reviews_dir=REVIEWS_DIR
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except DailyLimitError as exc:
        print(
            f"Daily limit reached: {exc}\nRun the same command later. Saved answers are reused.",
            file=sys.stderr,
        )
        return 3
    print(f"Possible bugs: {len(result.findings)} | Tokens: {result.tokens:,}")
    print(f"Report: {report_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
