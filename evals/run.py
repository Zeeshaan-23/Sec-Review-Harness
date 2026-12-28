"""Evaluation runner that executes the agent across task suites and summarizes results."""

from __future__ import annotations

import argparse
from collections import defaultdict
import csv
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys
from typing import Any, Callable

from agent.deps import run_v4a, run_v4b, run_v4c, run_v4d, run_v5e, run_v5f, run_v6
from agent.llm import DailyLimitError, LLMClient, PROVIDERS, get_client
from agent.loop import AgentConfig, run_agent
from agent.schema import Task, load_tasks
from evals.baselines import run_raw, run_raw_split
from agent.split import SPLIT_LARGE_MAX_TOKENS_TOTAL, run_split
from evals.score import score

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT_CSV = PROJECT_ROOT / "results" / "results.csv"

VARIANTS: dict[str, dict[str, Any]] = {
    "V0": {"runner": "raw"},
    "V0S": {"runner": "raw_split"},
    "V1": {"use_verifier": False},
    "V2": {"use_verifier": True},
    "V3": {"runner": "split"},
    "V3L": {"runner": "split", "max_tokens_total": SPLIT_LARGE_MAX_TOKENS_TOTAL},
    "V4A": {"runner": "v4a"},
    "V4B": {"runner": "v4b"},
    "V4C": {"runner": "v4c"},
    "V4D": {"runner": "v4d"},
    "V5E": {"runner": "v5e"},
    "V5F": {"runner": "v5f"},
    "V6": {"runner": "v6"},
}

# These variants write the target folder name into the prompt. On a clean task a name
# like "catercart-fixed" tells the model the answer, so run_eval skips that combination.
VARIANTS_NAMING_TARGET = frozenset({"V0", "V1", "V2"})

# Clean targets whose folder name gives nothing away. Any other clean target is skipped.
NEUTRAL_CLEAN_TARGETS = frozenset({"targets/notes-b"})

CSV_COLUMNS: list[str] = [
    "run_id",
    "timestamp",
    "git_commit",
    "task",
    "split",
    "provider",
    "model",
    "variant",
    "trial",
    "tp",
    "fp",
    "near_miss",
    "duplicates",
    "misses",
    "precision",
    "recall",
    "fabricated",
    "fabrication_rate",
    "steps",
    "stop_reason",
    "tokens",
    "latency_s",
    "cost",
    "trace_path",
    "findings_json",
]


@dataclass
class RunSummaryStats:
    """Pooled metrics for a single (model, variant) across complete trials."""

    model: str
    variant: str
    group_name: str
    complete_trials: list[int] = field(default_factory=list)
    incomplete_trials: list[int] = field(default_factory=list)
    recall_values: list[float] = field(default_factory=list)
    precision_values: list[float] = field(default_factory=list)
    fabrication_rates: list[float] = field(default_factory=list)
    fp_per_run: list[float] = field(default_factory=list)
    mean_steps: float = 0.0
    mean_tokens: float = 0.0
    mean_latency_s: float = 0.0


def get_git_commit(repo_root: Path = PROJECT_ROOT) -> str:
    """Return short HEAD commit hash, appending '-dirty' if tracked files have changes."""
    try:
        commit = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=repo_root,
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"

    try:
        dirty = subprocess.check_output(
            ["git", "status", "--porcelain", "--untracked-files=no"],
            cwd=repo_root,
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        dirty = ""

    return f"{commit}-dirty" if dirty else commit


def _resolve_provider_name(name_or_model: str) -> str:
    """Resolve a provider key or model ID to a key in PROVIDERS."""
    if name_or_model in PROVIDERS:
        return name_or_model
    for provider_name, cfg in PROVIDERS.items():
        if cfg.get("model") == name_or_model:
            return provider_name
    available = ", ".join(f"{name} ({cfg['model']})" for name, cfg in PROVIDERS.items())
    raise ValueError(f"Unknown model/provider {name_or_model!r}. Available: {available}")


def _is_request_too_large_error(exc: Exception) -> bool:
    """Return True for HTTP 413 request/payload too large errors."""
    status = getattr(exc, "status_code", None)
    if status is None:
        status = getattr(exc, "code", None)
    if status == 413:
        return True
    msg = str(exc).lower()
    return "413" in msg and ("large" in msg or "payload" in msg or "request" in msg)


def _load_existing_rows(csv_path: Path) -> list[dict[str, str]]:
    """Load existing rows from `csv_path`, or return [] if the file does not exist."""
    if not csv_path.is_file():
        return []
    with csv_path.open("r", encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def _append_row(csv_path: Path, row: dict[str, Any]) -> None:
    """Append a single CSV row immediately, writing the header if the file is new."""
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    write_header = not csv_path.is_file() or csv_path.stat().st_size == 0
    with csv_path.open("a", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_COLUMNS)
        if write_header:
            writer.writeheader()
        writer.writerow({col: row.get(col, "") for col in CSV_COLUMNS})
        fh.flush()


def _is_scored_row(row: dict[str, str]) -> bool:
    """Return True if a CSV row has numeric tp, fp, and misses values."""
    return (
        str(row.get("tp", "")).strip() != ""
        and str(row.get("fp", "")).strip() != ""
        and str(row.get("misses", "")).strip() != ""
    )


def _fmt_float_or_empty(val: float | None) -> str:
    return "" if val is None else f"{val:.6f}"


def _fmt_metric_range(values: list[float]) -> str:
    if not values:
        return "n/a"
    mean = sum(values) / len(values)
    lo = min(values)
    hi = max(values)
    return f"{mean:.3f} ({lo:.3f}-{hi:.3f})"


def compute_summary_stats(
    rows: list[dict[str, str]],
    tasks: list[Task],
    *,
    group_name: str,
    expected_trials: list[int] | None = None,
) -> list[RunSummaryStats]:
    """Compute pooled per-(model, variant) summary stats over complete trials only."""
    task_ids = {t.id for t in tasks}
    if not task_ids:
        return []

    by_mv_trial: dict[tuple[str, str], dict[int, list[dict[str, str]]]] = defaultdict(
        lambda: defaultdict(list)
    )
    for row in rows:
        if row.get("task") not in task_ids:
            continue
        model = row.get("model", "")
        variant = row.get("variant", "")
        try:
            trial = int(row.get("trial", ""))
        except ValueError:
            continue
        by_mv_trial[(model, variant)][trial].append(row)

    results: list[RunSummaryStats] = []
    for (model, variant) in sorted(by_mv_trial):
        trial_map = by_mv_trial[(model, variant)]
        all_trials = sorted(set(trial_map) | set(expected_trials or ()))
        stats = RunSummaryStats(model=model, variant=variant, group_name=group_name)

        steps_vals: list[float] = []
        token_vals: list[float] = []
        latency_vals: list[float] = []

        for trial in all_trials:
            trial_rows = trial_map.get(trial, [])
            scored_by_task: dict[str, dict[str, str]] = {}
            for r in trial_rows:
                if _is_scored_row(r):
                    scored_by_task[r["task"]] = r

            if not task_ids.issubset(scored_by_task):
                stats.incomplete_trials.append(trial)
                continue

            stats.complete_trials.append(trial)
            selected_rows = [scored_by_task[tid] for tid in sorted(task_ids)]
            tp_sum = sum(int(r["tp"]) for r in selected_rows)
            fp_sum = sum(int(r["fp"]) for r in selected_rows)
            misses_sum = sum(int(r["misses"]) for r in selected_rows)

            stats.fp_per_run.append(fp_sum / len(selected_rows))
            if tp_sum + misses_sum > 0:
                stats.recall_values.append(tp_sum / (tp_sum + misses_sum))
            if tp_sum + fp_sum > 0:
                stats.precision_values.append(tp_sum / (tp_sum + fp_sum))

            fab_vals = [
                float(r["fabrication_rate"])
                for r in selected_rows
                if str(r.get("fabrication_rate", "")).strip() != ""
            ]
            if fab_vals:
                stats.fabrication_rates.append(sum(fab_vals) / len(fab_vals))

            steps_vals.extend(float(r["steps"]) for r in selected_rows if str(r.get("steps", "")).strip() != "")
            token_vals.extend(float(r["tokens"]) for r in selected_rows if str(r.get("tokens", "")).strip() != "")
            latency_vals.extend(
                float(r["latency_s"]) for r in selected_rows if str(r.get("latency_s", "")).strip() != ""
            )

        if steps_vals:
            stats.mean_steps = sum(steps_vals) / len(steps_vals)
        if token_vals:
            stats.mean_tokens = sum(token_vals) / len(token_vals)
        if latency_vals:
            stats.mean_latency_s = sum(latency_vals) / len(latency_vals)

        results.append(stats)

    return results


def is_clean_task(task: Task) -> bool:
    """Return True if a task has no planted bugs, so every finding is a false positive."""
    return not task.ground_truth


def _group_by_target(tasks: list[Task]) -> list[tuple[str, list[Task]]]:
    """Group tasks by target folder name, so results from different apps are never pooled."""
    groups: dict[str, list[Task]] = {}
    for task in tasks:
        groups.setdefault(Path(task.target).name, []).append(task)
    return list(groups.items())


def _format_clean_table(
    rows: list[dict[str, str]],
    clean_tasks: list[Task],
    *,
    target_name: str,
    expected_trials: list[int] | None = None,
) -> str:
    """Format the clean-task table: false positives per run, with no recall or precision."""
    task_names = ", ".join(t.id for t in clean_tasks)
    lines = [
        f"\n=== Clean tasks ({task_names}) on {target_name} ===",
        f"{'Model':<26} {'Var':<4} {'Trials':<12} {'FP per run (min-max)':<24} {'Fab':<7} {'Steps':<6} {'Tokens':<8} {'Lat(s)':<7}",
        "-" * 100,
    ]
    stats_list = compute_summary_stats(
        rows, clean_tasks, group_name="Clean tasks", expected_trials=expected_trials
    )
    if not stats_list:
        lines.append("(no rows)")
    for s in stats_list:
        trials_str = f"{len(s.complete_trials)} done"
        if s.incomplete_trials:
            trials_str = f"{len(s.complete_trials)} (inc:{','.join(str(t) for t in s.incomplete_trials)})"
        fab_str = (
            f"{sum(s.fabrication_rates) / len(s.fabrication_rates):.3f}"
            if s.fabrication_rates
            else "n/a"
        )
        lines.append(
            f"{s.model:<26} {s.variant:<4} {trials_str:<12} "
            f"{_fmt_metric_range(s.fp_per_run):<24} "
            f"{fab_str:<7} {s.mean_steps:<6.1f} {s.mean_tokens:<8.0f} {s.mean_latency_s:<7.2f}"
        )
        if s.incomplete_trials:
            inc_str = ", ".join(str(t) for t in s.incomplete_trials)
            lines.append(f"  incomplete trials excluded from averages: {inc_str}")
    return "\n".join(lines)


def format_summary_table(
    rows: list[dict[str, str]],
    tasks: list[Task],
    *,
    expected_trials: list[int] | None = None,
) -> str:
    """Format separate summary tables per target app for scoped, whole-app and clean tasks."""
    clean_tasks = [t for t in tasks if is_clean_task(t)]
    scoped_tasks = [t for t in tasks if t.scope and not is_clean_task(t)]
    whole_app_tasks = [t for t in tasks if not t.scope and not is_clean_task(t)]

    sections: list[str] = []
    for label, target_name, group in [
        (label, target_name, group)
        for label, kind in (("Scoped tasks", scoped_tasks), ("Whole-app tasks", whole_app_tasks))
        for target_name, group in _group_by_target(kind)
    ]:
        stats_list = compute_summary_stats(
            rows, group, group_name=label, expected_trials=expected_trials
        )
        task_names = ", ".join(t.id for t in group)
        lines = [
            f"\n=== {label} ({task_names}) on {target_name} ===",
            f"{'Model':<26} {'Var':<4} {'Trials':<12} {'Recall (min-max)':<21} {'Prec (min-max)':<21} {'Fab':<7} {'Steps':<6} {'Tokens':<8} {'Lat(s)':<7}",
            "-" * 120,
        ]
        if not stats_list:
            lines.append("(no rows)")
        for s in stats_list:
            trials_str = f"{len(s.complete_trials)} done"
            if s.incomplete_trials:
                inc = ",".join(str(t) for t in s.incomplete_trials)
                trials_str = f"{len(s.complete_trials)} (inc:{inc})"
            fab_str = (
                f"{sum(s.fabrication_rates) / len(s.fabrication_rates):.3f}"
                if s.fabrication_rates
                else "n/a"
            )
            lines.append(
                f"{s.model:<26} {s.variant:<4} {trials_str:<12} "
                f"{_fmt_metric_range(s.recall_values):<21} "
                f"{_fmt_metric_range(s.precision_values):<21} "
                f"{fab_str:<7} {s.mean_steps:<6.1f} {s.mean_tokens:<8.0f} {s.mean_latency_s:<7.2f}"
            )
            if s.incomplete_trials:
                inc_str = ", ".join(str(t) for t in s.incomplete_trials)
                lines.append(f"  incomplete trials excluded from averages: {inc_str}")
        sections.append("\n".join(lines))

    for target_name, group in _group_by_target(clean_tasks):
        sections.append(
            _format_clean_table(
                rows, group, target_name=target_name, expected_trials=expected_trials
            )
        )

    return "\n".join(sections)


def run_eval(
    *,
    split: str,
    models: list[str],
    trials: int,
    variant: str,
    task_ids: list[str] | None = None,
    out_csv: Path = DEFAULT_OUT_CSV,
    repo_root: Path = PROJECT_ROOT,
    client_factory: Callable[[str, int], LLMClient | None] | None = None,
    max_steps: int = 20,
    max_tokens: int = 60000,
    traces_dir: Path | None = None,
    _exit_status: dict[str, int] | None = None,
) -> tuple[list[dict[str, str]], list[str]]:
    """Run all selected task x model x trial combinations, appending CSV rows as each finishes."""
    if variant not in VARIANTS:
        raise ValueError(f"Unknown variant {variant!r}. Available: {', '.join(VARIANTS)}")

    variant_cfg = VARIANTS[variant]
    provider_names = [_resolve_provider_name(m) for m in models]

    tasks_dir = repo_root / "tasks" / split
    all_tasks = load_tasks(tasks_dir)
    if task_ids:
        wanted = set(task_ids)
        selected_tasks = [t for t in all_tasks if t.id in wanted]
        missing = wanted - {t.id for t in selected_tasks}
        if missing:
            raise ValueError(f"Task(s) not found in tasks/{split}: {', '.join(sorted(missing))}")
    else:
        selected_tasks = all_tasks

    if variant in VARIANTS_NAMING_TARGET:
        revealing = [
            t for t in selected_tasks if is_clean_task(t) and t.target not in NEUTRAL_CLEAN_TARGETS
        ]
        for task in revealing:
            print(
                f"[skip] {task.id}: {variant} puts the target folder name in its prompt, "
                "which could reveal that this app is clean."
            )
        selected_tasks = [t for t in selected_tasks if t not in revealing]

    current_commit = get_git_commit(repo_root)
    existing_rows = _load_existing_rows(out_csv)

    different_commits = sorted(
        {
            r.get("git_commit", "")
            for r in existing_rows
            if r.get("git_commit", "") and r.get("git_commit", "") != current_commit
        }
    )
    if different_commits:
        print(
            f"Warning: {out_csv} contains rows from different git commit(s): "
            f"{', '.join(different_commits)} (current: {current_commit})."
        )

    completed_keys: set[tuple[str, str, str, str]] = {
        (
            r.get("task", ""),
            r.get("model", ""),
            r.get("variant", ""),
            str(r.get("trial", "")),
        )
        for r in existing_rows
    }

    factory = client_factory or (lambda p, t: get_client(p, trial=t))
    skipped_providers: set[str] = set()
    no_key_skipped = False
    hit_daily_limit = False
    failed_runs: list[str] = []
    interrupted = False

    try:
        for provider_name in provider_names:
            model_name = PROVIDERS[provider_name]["model"]
            if provider_name in skipped_providers:
                continue

            for trial in range(1, trials + 1):
                if provider_name in skipped_providers:
                    break

                client = factory(provider_name, trial)
                if client is None:
                    print(f"Skipping provider '{provider_name}': no client/API key configured.")
                    skipped_providers.add(provider_name)
                    no_key_skipped = True
                    break

                for task in selected_tasks:
                    resume_key = (task.id, client.model, variant, str(trial))
                    if resume_key in completed_keys:
                        print(f"[skip] {task.id} | {client.model} | {variant} | trial {trial}")
                        continue

                    run_id = f"{task.id}_{provider_name}_{variant}_t{trial}_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
                    timestamp = datetime.now(timezone.utc).isoformat()
                    cfg = AgentConfig(
                        max_steps=max_steps,
                        max_tokens_total=max_tokens,
                        use_verifier=bool(variant_cfg.get("use_verifier", False)),
                        repo_root=repo_root,
                        traces_dir=traces_dir,
                        run_id=run_id,
                    )

                    try:
                        if variant_cfg.get("runner") == "raw":
                            result = run_raw(task, client, cfg)
                        elif variant_cfg.get("runner") == "raw_split":
                            result = run_raw_split(task, client, cfg)
                        elif variant_cfg.get("runner") == "v4a":
                            result = run_v4a(task, client, cfg)
                        elif variant_cfg.get("runner") == "v4b":
                            result = run_v4b(task, client, cfg)
                        elif variant_cfg.get("runner") == "v4c":
                            result = run_v4c(task, client, cfg)
                        elif variant_cfg.get("runner") == "v4d":
                            result = run_v4d(task, client, cfg)
                        elif variant_cfg.get("runner") == "v5e":
                            result = run_v5e(task, client, cfg)
                        elif variant_cfg.get("runner") == "v5f":
                            result = run_v5f(task, client, cfg)
                        elif variant_cfg.get("runner") == "v6":
                            result = run_v6(task, client, cfg)
                        elif variant_cfg.get("runner") == "split":
                            split_limit = variant_cfg.get("max_tokens_total")
                            if split_limit is not None:
                                result = run_split(task, client, cfg, max_tokens_total=int(split_limit))
                            else:
                                result = run_split(task, client, cfg)
                        else:
                            result = run_agent(task, client, cfg)
                    except DailyLimitError as exc:
                        print(
                            f"[daily_limit] {provider_name} ({task.id}, trial {trial}): {exc}\n"
                            f"  Skipping remaining runs for '{provider_name}'. "
                            f"Resume later with the same command (already completed rows in {out_csv} will be skipped)."
                        )
                        skipped_providers.add(provider_name)
                        hit_daily_limit = True
                        break
                    except Exception as exc:
                        if _is_request_too_large_error(exc):
                            print(f"[413] {task.id} | {client.model} | {variant} | trial {trial}: {exc}")
                            row_413 = {
                                "run_id": run_id,
                                "timestamp": timestamp,
                                "git_commit": current_commit,
                                "task": task.id,
                                "split": task.split,
                                "provider": provider_name,
                                "model": client.model,
                                "variant": variant,
                                "trial": trial,
                                "tp": "",
                                "fp": "",
                                "near_miss": "",
                                "duplicates": "",
                                "misses": "",
                                "precision": "",
                                "recall": "",
                                "fabricated": "",
                                "fabrication_rate": "",
                                "steps": 0,
                                "stop_reason": "request_too_large",
                                "tokens": 0,
                                "latency_s": 0.0,
                                "cost": 0.0,
                                "trace_path": "",
                                "findings_json": "[]",
                            }
                            _append_row(out_csv, row_413)
                            completed_keys.add(resume_key)
                            continue

                        msg = f"{task.id} | {model_name} | {variant} | trial {trial}: {type(exc).__name__}: {exc}"
                        print(f"[error] {msg}")
                        failed_runs.append(msg)
                        continue

                    sc = score(result.findings, task.ground_truth)
                    row = {
                        "run_id": run_id,
                        "timestamp": timestamp,
                        "git_commit": current_commit,
                        "task": task.id,
                        "split": task.split,
                        "provider": provider_name,
                        "model": client.model,
                        "variant": variant,
                        "trial": trial,
                        "tp": sc.tp,
                        "fp": sc.fp,
                        "near_miss": sc.near_miss,
                        "duplicates": sc.duplicates,
                        "misses": sc.misses,
                        "precision": _fmt_float_or_empty(sc.precision),
                        "recall": _fmt_float_or_empty(sc.recall),
                        "fabricated": result.fabricated_count,
                        "fabrication_rate": f"{result.fabrication_rate:.6f}",
                        "steps": result.steps,
                        "stop_reason": result.stop_reason,
                        "tokens": result.tokens,
                        "latency_s": f"{result.latency_s:.4f}",
                        "cost": f"{result.cost:.6f}",
                        "trace_path": str(result.trace_path),
                        "findings_json": json.dumps([f.model_dump() for f in result.findings]),
                    }
                    _append_row(out_csv, row)
                    completed_keys.add(resume_key)
                    print(
                        f"[done] {task.id} | {client.model} | {variant} | trial {trial} | "
                        f"tp={sc.tp} fp={sc.fp} miss={sc.misses} stop={result.stop_reason} "
                        f"steps={result.steps} tokens={result.tokens}"
                    )
    except KeyboardInterrupt:
        interrupted = True
        print("\nInterrupted by user (Ctrl+C). Printing summary for completed runs...")

    final_rows = _load_existing_rows(out_csv)
    summary = format_summary_table(
        final_rows,
        selected_tasks,
        expected_trials=list(range(1, trials + 1)),
    )
    print(summary)

    if failed_runs:
        print("\nFailed runs (no row written):")
        for item in failed_runs:
            print(f"  - {item}")
    if interrupted:
        print(f"\nResume later with the same command; completed rows are saved in {out_csv}.")

    if _exit_status is not None:
        if interrupted:
            _exit_status["code"] = 130
        elif hit_daily_limit:
            _exit_status["code"] = 3
        elif failed_runs or no_key_skipped:
            _exit_status["code"] = 4
        else:
            _exit_status["code"] = 0

    return final_rows, failed_runs


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for running benchmark evaluations."""
    parser = argparse.ArgumentParser(description="Run secreview-agent evaluations.")
    parser.add_argument("--split", choices=("dev", "heldout"), required=True, help="Task split to evaluate.")
    parser.add_argument(
        "--models",
        required=True,
        help="Comma-separated provider names or model IDs (e.g. gemini-lite,groq).",
    )
    parser.add_argument("--trials", type=int, default=1, help="Number of trials per task/model (default: 1).")
    parser.add_argument(
        "--variant",
        choices=tuple(VARIANTS),
        default="V2",
        help="Review variant to evaluate (default: V2).",
    )
    parser.add_argument("--tasks", default="", help="Optional comma-separated task IDs (e.g. D01,D02).")
    parser.add_argument("--out", default=str(DEFAULT_OUT_CSV), help="Output CSV path (default: results/results.csv).")
    parser.add_argument("--max-steps", type=int, default=20, help="Maximum agent steps (default: 20).")
    parser.add_argument("--max-tokens", type=int, default=60000, help="Maximum total tokens per run (default: 60000).")
    parser.add_argument(
        "--i-am-done-tuning",
        action="store_true",
        help="Required confirmation flag to run --split heldout.",
    )
    args = parser.parse_args(argv)

    if args.split == "heldout" and not args.i_am_done_tuning:
        print(
            "Error: refusing to run --split heldout without --i-am-done-tuning.",
            file=sys.stderr,
        )
        return 1

    models = [m.strip() for m in args.models.split(",") if m.strip()]
    task_ids = [t.strip() for t in args.tasks.split(",") if t.strip()] or None
    out_csv = Path(args.out)

    exit_status: dict[str, int] = {}
    run_eval(
        split=args.split,
        models=models,
        trials=args.trials,
        variant=args.variant,
        task_ids=task_ids,
        out_csv=out_csv,
        max_steps=args.max_steps,
        max_tokens=args.max_tokens,
        _exit_status=exit_status,
    )
    return exit_status.get("code", 0)


if __name__ == "__main__":
    raise SystemExit(main())
