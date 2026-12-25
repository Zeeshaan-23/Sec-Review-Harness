"""Semgrep baseline (variant SG): scan each dev target and score it like any other reviewer.

Semgrep runs from its own virtual environment (.venv-semgrep) so its packages cannot
clash with the project's. Metrics are off, and it gets exactly the files the sandbox shows.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import time
from typing import Any

import yaml

from agent.schema import Finding, Task, VulnClass, load_tasks
from agent.tools import Sandbox, _iter_scoped_files
from evals.run import (
    PROJECT_ROOT,
    _append_row,
    _fmt_float_or_empty,
    _load_existing_rows,
    format_summary_table,
    get_git_commit,
)
from evals.score import score

MAP_PATH = Path(__file__).resolve().parent / "semgrep_map.yaml"
RULESETS = ("p/default", "p/owasp-top-ten")
SCAN_TIMEOUT_S = 280
SEVERITY = {"INFO": "low", "LOW": "low", "WARNING": "medium", "MEDIUM": "medium", "ERROR": "high", "HIGH": "high", "CRITICAL": "critical"}
_CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)


@dataclass
class SemgrepFindings:
    """Semgrep results split into scoreable findings and unmapped rule ids."""

    findings: list[Finding] = field(default_factory=list)
    unmapped: list[str] = field(default_factory=list)


def load_map(path: Path = MAP_PATH) -> tuple[list[tuple[re.Pattern[str], VulnClass]], dict[int, VulnClass]]:
    """Load the rule-pattern list and the CWE table, checking every class name."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    patterns = [
        (re.compile(entry["pattern"], re.IGNORECASE), VulnClass(entry["vuln_class"]))
        for entry in data["rule_patterns"]
    ]
    return patterns, {int(num): VulnClass(name) for num, name in data["cwe"].items()}


def classify(result: dict[str, Any], mapping: tuple[list, dict]) -> VulnClass | None:
    """Return the vulnerability class for one Semgrep result, or None if unmapped."""
    patterns, cwe_map = mapping
    rule_name = result["check_id"].rsplit(".", 1)[-1]
    for pattern, vuln_class in patterns:
        if pattern.search(rule_name):
            return vuln_class
    cwe = result.get("extra", {}).get("metadata", {}).get("cwe", [])
    for text in [cwe] if isinstance(cwe, str) else cwe:
        match = _CWE_RE.search(str(text))
        if match and int(match.group(1)) in cwe_map:
            return cwe_map[int(match.group(1))]
    return None


def convert(report: dict[str, Any], sandbox: Sandbox, mapping: tuple[list, dict]) -> SemgrepFindings:
    """Convert a Semgrep JSON report into findings, keeping only files inside the scope."""
    out = SemgrepFindings()
    seen: set[tuple[str, str, int, int]] = set()
    for result in report["results"]:
        path = Path(result["path"])
        absolute = path if path.is_absolute() else sandbox.root / path
        rel = absolute.resolve().relative_to(sandbox.root).as_posix()
        start, end = result["start"]["line"], result["end"]["line"]
        key = (result["check_id"], rel, start, end)
        if not sandbox.is_in_scope(rel) or key in seen:
            continue
        seen.add(key)
        vuln_class = classify(result, mapping)
        if vuln_class is None:
            out.unmapped.append(result["check_id"])
            continue
        lines = absolute.read_text(encoding="utf-8", errors="replace").splitlines()
        extra = result.get("extra", {})
        out.findings.append(
            Finding(
                vuln_class=vuln_class,
                file=rel,
                line_start=start,
                line_end=end,
                evidence="\n".join(lines[start - 1 : end]) or result["check_id"],
                severity=SEVERITY.get(str(extra.get("severity", "")).upper(), "medium"),
                explanation=f"{result['check_id']}: {extra.get('message', '')}".strip(),
            )
        )
    return out


def run_semgrep(target: Path, exe: Path) -> tuple[dict[str, Any], float]:
    """Scan the sandbox-visible files of `target` and return (JSON report, seconds)."""
    files = [rel for rel, _ in _iter_scoped_files(Sandbox(target))]
    cmd = [str(exe), "scan", "--metrics=off", "--disable-version-check", "--json", "--quiet"]
    for ruleset in RULESETS:
        cmd += ["--config", ruleset]
    env = {**os.environ, "PYTHONUTF8": "1", "PATH": f"{exe.parent}{os.pathsep}{os.environ.get('PATH', '')}"}
    started = time.monotonic()
    proc = subprocess.run(
        [*cmd, *files], cwd=target, env=env, capture_output=True, text=True,
        encoding="utf-8", timeout=SCAN_TIMEOUT_S,
    )
    seconds = time.monotonic() - started
    if proc.returncode not in (0, 1) or not proc.stdout.strip():
        raise RuntimeError(f"Semgrep failed (exit {proc.returncode}): {proc.stderr[-2000:]}")
    return json.loads(proc.stdout), seconds


def build_row(task: Task, converted: SemgrepFindings, *, seconds: float, commit: str, trace: Path) -> dict[str, Any]:
    """Score one task. Unmapped results are added to the false positives."""
    sc = score(converted.findings, task.ground_truth)
    fp = sc.fp + len(converted.unmapped)
    precision = sc.tp / (sc.tp + fp) if sc.tp + fp else None
    now = datetime.now(timezone.utc)
    return {
        "run_id": f"{task.id}_semgrep_SG_t1_{now.strftime('%Y%m%dT%H%M%SZ')}",
        "timestamp": now.isoformat(),
        "git_commit": commit,
        "task": task.id,
        "split": task.split,
        "provider": "semgrep",
        "model": "semgrep",
        "variant": "SG",
        "trial": 1,
        "tp": sc.tp,
        "fp": fp,
        "near_miss": sc.near_miss,
        "duplicates": sc.duplicates,
        "misses": sc.misses,
        "precision": _fmt_float_or_empty(precision),
        "recall": _fmt_float_or_empty(sc.recall),
        "fabricated": 0,
        "fabrication_rate": "0.000000",
        "steps": 1,
        "stop_reason": f"unmapped:{len(converted.unmapped)}",
        "tokens": 0,
        "latency_s": f"{seconds:.4f}",
        "cost": "0.000000",
        "trace_path": str(trace),
        "findings_json": json.dumps([f.model_dump() for f in converted.findings]),
    }


def main(argv: list[str] | None = None) -> int:
    """Scan every dev target once, then score each task from its target's report."""
    parser = argparse.ArgumentParser(description="Run the Semgrep baseline on the dev tasks.")
    parser.add_argument("--out", type=Path, default=PROJECT_ROOT / "results" / "semgrep.csv")
    parser.add_argument("--exe", type=Path, default=PROJECT_ROOT / ".venv-semgrep" / "Scripts" / "semgrep.exe")
    args = parser.parse_args(argv)
    if _load_existing_rows(args.out):
        parser.error(f"{args.out} already has rows; choose another --out file.")

    tasks = load_tasks(PROJECT_ROOT / "tasks" / "dev")
    mapping = load_map()
    commit = get_git_commit()
    traces = PROJECT_ROOT / "results" / "traces"
    traces.mkdir(parents=True, exist_ok=True)

    reports: dict[str, tuple[dict[str, Any], float, Path]] = {}
    for target in sorted({t.target for t in tasks}):
        report, seconds = run_semgrep(PROJECT_ROOT / target, args.exe)
        trace = traces / f"semgrep_{Path(target).name}.json"
        trace.write_text(json.dumps(report), encoding="utf-8")
        reports[target] = (report, seconds, trace)

    for task in tasks:
        report, seconds, trace = reports[task.target]
        converted = convert(report, Sandbox(PROJECT_ROOT / task.target, scope=task.scope), mapping)
        row = build_row(task, converted, seconds=seconds, commit=commit, trace=trace)
        _append_row(args.out, row)
        print(f"[done] {task.id} | tp={row['tp']} fp={row['fp']} miss={row['misses']} unmapped={converted.unmapped}")

    print(format_summary_table(_load_existing_rows(args.out), tasks, expected_trials=[1]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
