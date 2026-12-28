"""Compare two variants of one model on one task group, using saved result CSVs.

Example:
    python scripts/compare.py --csv results/v0_repaired.csv results/v0s.csv \
        --model gemini-3.5-flash-lite --a V0 --b V0S --tasks D09
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import json
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.schema import Task, load_finding, load_tasks
from evals.run import (
    RunSummaryStats,
    _fmt_metric_range,
    _load_existing_rows,
    compute_summary_stats,
    is_clean_task,
)
from evals.score import score

MIN_TRIALS = 3
# These runs never showed routes/ and views/ to the agent (see DECISIONS.md).
INVALID_FILE = "d09_final_answer.csv"
INVALID_D09_FILE = "results.csv"
# Group name -> (id of that app's whole-app task, whether to use the app's scoped tasks).
GROUPS = {
    "scoped": ("D09", True),
    "D09": ("D09", False),
    "notes-scoped": ("D19", True),
    "D19": ("D19", False),
}


def select_tasks(tasks: list[Task], group: str) -> list[Task]:
    """Return one app's scoped tasks or its whole-app task, so two apps are never pooled."""
    whole_id, scoped = GROUPS[group]
    target = next((t.target for t in tasks if t.id == whole_id), None)
    return [
        t for t in tasks
        if t.target == target and not is_clean_task(t) and bool(t.scope) == scoped
    ]


def load_rows(paths: list[Path], model: str, variants: list[str], tasks: list[Task]) -> list[dict[str, str]]:
    """Load the matching rows, refusing known-invalid data and repeated runs."""
    task_ids = {t.id for t in tasks}
    rows: list[dict[str, str]] = []
    seen: dict[tuple[str, str, str], Path] = {}
    for path in paths:
        if not path.is_file():
            raise ValueError(f"File not found: {path}")
        if path.name.lower() == INVALID_FILE:
            raise ValueError(f"{path.name} is invalid: the agent was never shown the app's main files.")
        if path.name.lower() == INVALID_D09_FILE and "D09" in task_ids:
            raise ValueError(f"The D09 rows in {path.name} are invalid. Use d09_fair.csv for V2 instead.")
        for row in _load_existing_rows(path):
            if row["model"] != model or row["variant"] not in variants or row["task"] not in task_ids:
                continue
            key = (row["variant"], row["task"], row["trial"])
            if key in seen:
                raise ValueError(f"{' '.join(key)} appears twice ({seen[key]} and {path}). Pass only one of them.")
            seen[key] = path
            rows.append(row)
    return rows


def class_recall(rows: list[dict[str, str]], tasks: list[Task], stats: RunSummaryStats) -> dict[str, tuple[int, int]]:
    """Return {class: (found, planted)} over the complete trials, using the normal scorer."""
    truth = {t.id: t.ground_truth for t in tasks}
    totals: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for row in rows:
        if row["variant"] != stats.variant or int(row["trial"]) not in stats.complete_trials:
            continue
        result = score([load_finding(f) for f in json.loads(row["findings_json"])], truth[row["task"]])
        if result.tp != int(row["tp"]):
            raise ValueError(f"{row['run_id']}: saved tp={row['tp']} but scoring now gives {result.tp}.")
        for vuln_class, item in result.per_class.items():
            if item.tp + item.misses:
                totals[vuln_class.value][0] += item.tp
                totals[vuln_class.value][1] += item.tp + item.misses
    return {name: (found, planted) for name, (found, planted) in totals.items()}


def verdict(a: RunSummaryStats, b: RunSummaryStats) -> str:
    """Name a winner only if both have enough trials and their recall ranges do not touch."""
    for stats in (a, b):
        if len(stats.complete_trials) < MIN_TRIALS:
            return (
                f"not proven ({stats.variant} has {len(stats.complete_trials)} complete trial(s), "
                f"needs at least {MIN_TRIALS})"
            )
    low, high = sorted((a, b), key=lambda s: min(s.recall_values))
    if max(low.recall_values) >= min(high.recall_values):
        return "not proven (the recall ranges overlap)"
    return f"{high.variant} has higher recall than {low.variant} (the ranges do not overlap)"


def compare(paths: list[Path], model: str, a: str, b: str, group: str, tasks: list[Task]) -> str:
    """Build the full comparison report as text."""
    if a == b:
        raise ValueError("--a and --b must be different variants.")
    selected = select_tasks(tasks, group)
    rows = load_rows(paths, model, [a, b], selected)
    by_variant = {s.variant: s for s in compute_summary_stats(rows, selected, group_name=group)}
    for name in (a, b):
        if name not in by_variant:
            raise ValueError(f"No {name} rows for model {model} on these tasks.")

    lines = [f"{model} on {', '.join(t.id for t in selected)}"]
    for name in (a, b):
        s = by_variant[name]
        fp = sum(int(r["fp"]) for r in rows if r["variant"] == name and int(r["trial"]) in s.complete_trials)
        fab = f"{sum(s.fabrication_rates) / len(s.fabrication_rates):.3f}" if s.fabrication_rates else "n/a"
        lines += [
            f"\n{name}",
            f"  complete trials:       {len(s.complete_trials)}",
            f"  recall per trial:      {', '.join(f'{v:.3f}' for v in s.recall_values) or 'n/a'}",
            f"  recall mean (min-max): {_fmt_metric_range(s.recall_values)}",
            f"  false positives:       {fp} in total",
            f"  fabrication rate:      {fab}",
            f"  mean tokens per task:  {s.mean_tokens:.0f}",
        ]
        if s.incomplete_trials:
            lines.append(f"  incomplete trials left out: {', '.join(map(str, s.incomplete_trials))}")

    recall_a, recall_b = (class_recall(rows, selected, by_variant[name]) for name in (a, b))
    lines.append(f"\n{'Found / planted, all trials':<28} {a:>8} {b:>8}")
    for name in sorted(recall_a.keys() | recall_b.keys()):
        cells = ["{}/{}".format(*side[name]) if name in side else "n/a" for side in (recall_a, recall_b)]
        lines.append(f"{name:<28} {cells[0]:>8} {cells[1]:>8}")
    lines.append(f"\nVerdict: {verdict(by_variant[a], by_variant[b])}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = argparse.ArgumentParser(description="Compare two variants using saved result CSVs.")
    parser.add_argument("--csv", nargs="+", type=Path, required=True, help="One or more result CSV files.")
    parser.add_argument("--model", required=True, help="Model id as written in the CSV.")
    parser.add_argument("--a", required=True, help="First variant, e.g. V0.")
    parser.add_argument("--b", required=True, help="Second variant, e.g. V0S.")
    parser.add_argument("--split", choices=("dev", "heldout"), default="dev", help="Task split to load (default: dev).")
    parser.add_argument("--tasks", choices=tuple(GROUPS), required=True,
                        help="CaterCart: scoped = D01-D08, D09 = whole app. Notes: notes-scoped = D11-D18, D19 = whole app.")
    args = parser.parse_args(argv)
    try:
        tasks = load_tasks(PROJECT_ROOT / "tasks" / args.split)
        print(compare(args.csv, args.model, args.a, args.b, args.tasks, tasks))
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
