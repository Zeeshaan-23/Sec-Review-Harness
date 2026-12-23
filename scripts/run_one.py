"""Run the security review agent on a single task and print the resulting findings."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

# Ensure project root is on sys.path when running `python scripts/run_one.py`.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.llm import PROVIDERS, get_client  # noqa: E402
from agent.loop import AgentConfig, run_agent  # noqa: E402
from agent.schema import Task, load_tasks  # noqa: E402


def _find_task(task_id: str, tasks_root: Path) -> Task | None:
    """Search `tasks/dev` and `tasks/heldout` for a task matching `task_id`."""
    for split in ("dev", "heldout"):
        folder = tasks_root / split
        if not folder.is_dir():
            continue
        for task in load_tasks(folder):
            if task.id == task_id:
                return task
    return None


def _resolve_provider_name(model_arg: str) -> str:
    """Resolve either a provider key (e.g. 'gemini') or a model ID to a provider key."""
    if model_arg in PROVIDERS:
        return model_arg
    for provider_name, cfg in PROVIDERS.items():
        if cfg.get("model") == model_arg:
            return provider_name
    available = ", ".join(f"{name} ({cfg['model']})" for name, cfg in PROVIDERS.items())
    raise ValueError(f"Unknown model/provider {model_arg!r}. Available: {available}")


def main() -> int:
    """CLI entrypoint to run one benchmark task and print its findings."""
    parser = argparse.ArgumentParser(description="Run secreview-agent on a single task.")
    parser.add_argument("--task", required=True, help="Task ID to run (from tasks/dev or tasks/heldout).")
    parser.add_argument(
        "--model",
        required=True,
        help="Provider name or model ID (e.g. gemini, gemini-lite, groq).",
    )
    parser.add_argument("--max-steps", type=int, default=20, help="Maximum agent steps (default: 20).")
    parser.add_argument(
        "--max-tokens",
        type=int,
        default=60000,
        help="Maximum total tokens per run (default: 60000).",
    )
    parser.add_argument(
        "--trial",
        type=int,
        default=1,
        help="Trial number for per-trial caching (default: 1).",
    )
    args = parser.parse_args()

    task = _find_task(args.task, PROJECT_ROOT / "tasks")
    if task is None:
        print(f"Error: task {args.task!r} not found under {PROJECT_ROOT / 'tasks'}.", file=sys.stderr)
        return 1

    try:
        provider_name = _resolve_provider_name(args.model)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    client = get_client(provider_name, trial=args.trial)
    if client is None:
        print(f"Error: provider {provider_name!r} has no API key configured.", file=sys.stderr)
        return 1

    config = AgentConfig(
        max_steps=args.max_steps,
        max_tokens_total=args.max_tokens,
        repo_root=PROJECT_ROOT,
    )
    result = run_agent(task, client, config)

    print(
        f"Task: {task.id} | Model: {client.model} | Stop: {result.stop_reason} | "
        f"Steps: {result.steps} | Tokens: {result.tokens} | "
        f"Latency: {result.latency_s:.2f}s | Cost: ${result.cost:.6f}"
    )
    print(f"Trace: {result.trace_path}")
    print(json.dumps([f.model_dump() for f in result.findings], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
