"""Automated build-learn-eval-report loop driver.

Usage:
    python scripts/loop.py jobs/NAME.md [--evals-only]
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import ctypes
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
from typing import Any, Callable, Iterator
from urllib.parse import unquote, urlparse
from zoneinfo import ZoneInfo

import yaml

try:
    from rich.console import Console
    from rich.markdown import Markdown
    from rich.panel import Panel
    from rich.rule import Rule
    from rich.table import Table
    from rich.text import Text
    HAS_RICH = True
except ImportError:
    Console = None  # type: ignore[assignment]
    Markdown = None  # type: ignore[assignment]
    Panel = None  # type: ignore[assignment]
    Rule = None  # type: ignore[assignment]
    Table = None  # type: ignore[assignment]
    Text = None  # type: ignore[assignment]
    HAS_RICH = False

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.llm import PROVIDERS

LA_TZ = ZoneInfo("America/Los_Angeles")
MAX_LIMIT_WAITS = 3
MAX_SLEEP_STEP_S = 60.0
AGY_PRINT_TIMEOUT = "15m"
GIT_STATUS_CMD = ["git", "status", "--porcelain", "--untracked-files=all"]
AFTER_BUILD_NEXT_STEP = "Review the changes, commit them yourself, then run the same job with --evals-only."

# Windows SetThreadExecutionState flags
ES_CONTINUOUS = 0x80000000
ES_SYSTEM_REQUIRED = 0x00000001


class LoopError(RuntimeError):
    """Raised when the loop must stop cleanly with a reason and next step."""

    def __init__(self, reason: str, next_step: str) -> None:
        super().__init__(reason)
        self.reason = reason
        self.next_step = next_step


@dataclass
class Job:
    """Parsed job specification from jobs/NAME.md."""

    name: str
    path: Path
    title: str
    commit_message: str
    files: list[str]
    evals: list[list[str]]
    compare: list[list[str]] = field(default_factory=list)
    body: str = ""


def parse_job_file(path: Path) -> Job:
    """Parse a job markdown file with YAML front matter and optional body."""
    raw = path.read_text(encoding="utf-8")
    if not raw.startswith("---"):
        raise LoopError(
            f"Job file {path} is missing YAML front matter (expected leading '---').",
            "Add YAML front matter delimited by '---' lines and rerun.",
        )

    lines = raw.splitlines(keepends=True)
    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        raise LoopError(
            f"Job file {path} has unterminated YAML front matter.",
            "Add a closing '---' line after the YAML fields and rerun.",
        )

    meta = yaml.safe_load("".join(lines[1:end_idx])) or {}
    if not isinstance(meta, dict):
        raise LoopError(
            f"Job file {path} front matter must be a YAML mapping.",
            "Fix the front matter syntax and rerun.",
        )

    body = "".join(lines[end_idx + 1 :]).strip()

    for key in ("title", "commit_message", "files", "evals"):
        if key not in meta:
            raise LoopError(
                f"Job file {path} is missing required field '{key}'.",
                f"Add '{key}' to the YAML front matter and rerun.",
            )

    def _as_arg_lists(value: Any, field_name: str) -> list[list[str]]:
        if value is None:
            return []
        if not isinstance(value, list) or not all(isinstance(item, list) for item in value):
            raise LoopError(
                f"Job field '{field_name}' must be a list of argument lists.",
                f"Update '{field_name}' in {path} to be a list of lists of strings.",
            )
        return [[str(a) for a in item] for item in value]

    files = meta["files"]
    if not isinstance(files, list) or not all(isinstance(f, str) for f in files):
        raise LoopError(
            f"Job field 'files' must be a list of strings.",
            f"Update 'files' in {path} and rerun.",
        )

    return Job(
        name=path.stem,
        path=path,
        title=str(meta["title"]),
        commit_message=str(meta["commit_message"]),
        files=[str(f) for f in files],
        evals=_as_arg_lists(meta["evals"], "evals"),
        compare=_as_arg_lists(meta.get("compare", []), "compare"),
        body=body,
    )


def _normalize_rel_path(path_str: str) -> str:
    """Normalize a repository-relative path for prefix matching."""
    cleaned = path_str.strip().strip('"').replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.rstrip("/")


def is_path_allowed(rel_path: str, allowed_entries: list[str]) -> bool:
    """Return True if rel_path matches or is inside one of allowed_entries."""
    norm = _normalize_rel_path(rel_path)
    for entry in allowed_entries:
        allowed = _normalize_rel_path(entry)
        if not allowed:
            continue
        if norm == allowed or norm.startswith(allowed + "/"):
            return True
    return False


def parse_porcelain_paths(output: str) -> list[str]:
    """Extract changed and untracked file paths from `git status --porcelain` output."""
    paths: list[str] = []
    for line in output.splitlines():
        if len(line) < 4:
            continue
        body = line[3:]
        if " -> " in body:
            old_p, new_p = body.split(" -> ", 1)
            paths.append(_normalize_rel_path(old_p))
            paths.append(_normalize_rel_path(new_p))
        else:
            paths.append(_normalize_rel_path(body))
    return [p for p in paths if p]


def parse_untracked_paths(output: str) -> list[str]:
    """Extract untracked file paths (`??`) from `git status --porcelain` output."""
    paths: list[str] = []
    for line in output.splitlines():
        if line.startswith("?? "):
            paths.append(_normalize_rel_path(line[3:]))
    return [p for p in paths if p]


def extract_arg_values(args: list[str], flag: str) -> list[str]:
    """Return values passed to `flag` in either `--flag val` or `--flag=val` form."""
    values: list[str] = []
    prefix = f"{flag}="
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == flag and i + 1 < len(args):
            values.append(args[i + 1])
            i += 2
            continue
        if tok.startswith(prefix):
            values.append(tok[len(prefix) :])
        i += 1
    return values


def _is_gemini_model_token(token: str) -> bool:
    """Return True if a --models entry refers to a Gemini provider or model."""
    t = token.strip()
    if not t:
        return False
    if t in PROVIDERS:
        return t.startswith("gemini") or str(PROVIDERS[t].get("model", "")).startswith("gemini")
    for prov_name, cfg in PROVIDERS.items():
        if cfg.get("model") == t:
            return prov_name.startswith("gemini") or t.startswith("gemini")
    return t.startswith("gemini")


def all_models_are_gemini(eval_args: list[str]) -> bool:
    """Return True if every model listed in eval_args's --models flag is Gemini."""
    raw_values = extract_arg_values(eval_args, "--models")
    models = [m.strip() for v in raw_values for m in v.split(",") if m.strip()]
    if not models:
        return False
    return all(_is_gemini_model_token(m) for m in models)


def next_la_midnight_plus_5(now: datetime) -> datetime:
    """Return 5 minutes after the next midnight in America/Los_Angeles."""
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    now_la = now.astimezone(LA_TZ)
    next_day = now_la.date() + timedelta(days=1)
    return datetime(next_day.year, next_day.month, next_day.day, 0, 5, 0, tzinfo=LA_TZ)


def wait_until(
    target: datetime,
    *,
    now_fn: Callable[[], datetime],
    sleep_fn: Callable[[float], None],
    max_step_s: float = MAX_SLEEP_STEP_S,
) -> None:
    """Sleep in steps of at most max_step_s, checking the clock each time."""
    target_utc = target.astimezone(timezone.utc)
    while True:
        remaining = (target_utc - now_fn().astimezone(timezone.utc)).total_seconds()
        if remaining <= 0:
            return
        sleep_fn(min(remaining, max_step_s))


@contextmanager
def keep_awake() -> Iterator[None]:
    """Keep Windows awake while running/waiting, always restoring previous state."""
    if sys.platform != "win32":
        yield
        return

    set_state = ctypes.windll.kernel32.SetThreadExecutionState
    set_state(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)
    try:
        yield
    finally:
        set_state(ES_CONTINUOUS)


def _extract_agy_text(payload: dict[str, Any]) -> str:
    """Extract the human-readable text field from an agy JSON response."""
    for key in ("result", "response", "output", "text", "message"):
        val = payload.get(key)
        if isinstance(val, str):
            return val
    return json.dumps(payload, indent=2)


def _parse_json_object(raw: str) -> dict[str, Any] | None:
    """Parse a JSON object from raw text, tolerating surrounding markdown fences."""
    text = raw.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", text, flags=re.DOTALL)
        if not match:
            return None
        try:
            obj = json.loads(match.group(0))
            return obj if isinstance(obj, dict) else None
        except json.JSONDecodeError:
            return None


def parse_agy_response(stdout: str, stderr: str) -> tuple[dict[str, Any], str]:
    """Parse `agy --output-format json` stdout and validate status == 'SUCCESS'."""
    payload = _parse_json_object(stdout)
    if payload is None:
        raise LoopError(
            f"agy did not return valid JSON.\nstdout: {stdout[:500]}\nstderr: {stderr[:500]}",
            "Inspect agy output and rerun when ready.",
        )
    status = payload.get("status")
    if status != "SUCCESS":
        raise LoopError(
            f"agy returned status {status!r} (expected 'SUCCESS').",
            "Check agy stderr above, resolve the issue, and rerun.",
        )
    return payload, _extract_agy_text(payload)


def parse_learn_json(text: str) -> dict[str, str]:
    """Extract question, answer, and explanation from agy's LEARN response."""
    obj = _parse_json_object(text)
    if obj is None:
        raise LoopError(
            "LEARN response from agy was not valid JSON with question/answer/explanation.",
            "Rerun the job after checking results/loop/NAME/learn_response.txt.",
        )
    for key in ("question", "answer", "explanation"):
        if not isinstance(obj.get(key), str) or not obj[key].strip():
            raise LoopError(
                f"LEARN JSON is missing non-empty '{key}'.",
                "Rerun the job after checking results/loop/NAME/learn_response.txt.",
            )
    return {
        "question": obj["question"].strip(),
        "answer": obj["answer"].strip(),
        "explanation": obj["explanation"].strip(),
    }


def extract_eval_tables(output: str) -> str:
    """Extract summary tables printed by evals.run (sections starting with '=== ')."""
    idx = output.find("=== ")
    if idx == -1:
        return output.strip()
    return output[idx:].strip()


def append_learning_entry(
    learning_path: Path,
    *,
    date_str: str,
    title: str,
    prediction: str,
    question: str,
    user_answer: str,
    explanation: str,
) -> None:
    """Append a structured learning entry to docs/LEARNING.md."""
    learning_path.parent.mkdir(parents=True, exist_ok=True)
    entry = (
        f"\n## {date_str} — {title}\n\n"
        f"- **Prediction:** {prediction}\n"
        f"- **Question:** {question}\n"
        f"- **My answer:** {user_answer}\n"
        f"- **Explanation:** {explanation}\n"
    )
    with learning_path.open("a", encoding="utf-8") as fh:
        fh.write(entry)


def _default_run(
    cmd: list[str],
    *,
    cwd: Path,
    stdin_devnull: bool = False,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=cwd,
        stdin=subprocess.DEVNULL if stdin_devnull else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def _format_cmd_output(res: subprocess.CompletedProcess[str]) -> str:
    """Format both stdout and stderr of a failed command."""
    parts = [p.strip() for p in (res.stdout or "", res.stderr or "") if p and p.strip()]
    return "\n".join(parts) if parts else "(no output)"


def _default_stream(cmd: list[str], *, cwd: Path, print_fn: Callable[[str], None]) -> tuple[int, str]:
    """Run a command, streaming combined stdout/stderr live and returning (code, text)."""
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    chunks: list[str] = []
    assert proc.stdout is not None
    for line in proc.stdout:
        print_fn(line.rstrip("\r\n"))
        chunks.append(line)
    rc = proc.wait()
    return rc, "".join(chunks)


def _require_branch_main(
    run_fn: Callable[..., subprocess.CompletedProcess[str]],
    repo_root: Path,
) -> None:
    branch = run_fn(["git", "branch", "--show-current"], cwd=repo_root)
    if branch.returncode != 0:
        raise LoopError(
            f"git branch failed: {_format_cmd_output(branch)}",
            "Check your git branch and rerun.",
        )
    current = branch.stdout.strip()
    if current != "main":
        raise LoopError(
            f"Current branch is '{current}', expected 'main'.",
            "Switch to the 'main' branch and rerun.",
        )


def _require_clean_and_main(
    run_fn: Callable[..., subprocess.CompletedProcess[str]],
    repo_root: Path,
) -> None:
    status = run_fn(GIT_STATUS_CMD, cwd=repo_root)
    if status.returncode != 0:
        raise LoopError(
            f"git status failed: {_format_cmd_output(status)}",
            "Check that this folder is a valid git repository and rerun.",
        )
    if status.stdout.strip():
        raise LoopError(
            "Git working tree is not clean.",
            "Commit or clean up your local changes, then rerun.",
        )
    _require_branch_main(run_fn, repo_root)


def _require_evals_only_state(
    run_fn: Callable[..., subprocess.CompletedProcess[str]],
    repo_root: Path,
    allowed_paths: list[str],
) -> None:
    _require_branch_main(run_fn, repo_root)
    status = run_fn(GIT_STATUS_CMD, cwd=repo_root)
    if status.returncode != 0:
        raise LoopError(
            f"git status failed: {_format_cmd_output(status)}",
            "Check that this folder is a valid git repository and rerun.",
        )
    changed = parse_porcelain_paths(status.stdout)
    allowed_norm = {_normalize_rel_path(p) for p in allowed_paths if _normalize_rel_path(p)}
    unexpected = sorted({p for p in changed if _normalize_rel_path(p) not in allowed_norm})
    if unexpected:
        raise LoopError(
            f"Unexpected changed or staged file(s) for --evals-only: {', '.join(unexpected)}.",
            "Commit or clean up those files, then rerun with --evals-only.",
        )


def _render_rich(renderable: Any, *, print_fn: Callable[[str], None]) -> str:
    """Render a Rich renderable to a string without ever interpreting markup."""
    use_color = print_fn is print and sys.stdout.isatty()
    width = max(100, shutil.get_terminal_size(fallback=(100, 24)).columns)
    buf = io.StringIO()
    console = Console(
        file=buf,
        force_terminal=use_color,
        no_color=not use_color,
        markup=False,
        highlight=False,
        width=width,
    )
    console.print(renderable)
    return buf.getvalue().rstrip("\r\n")


def _print_literal(text: str, print_fn: Callable[[str], None]) -> None:
    """Print untrusted or external text literally, never as Rich markup."""
    print_fn(text)


def _print_step(number: int, name: str, print_fn: Callable[[str], None], *, total: int = 7) -> None:
    """Print a single numbered heading before a loop stage."""
    heading = f"Step {number} of {total}: {name}"
    if HAS_RICH:
        print_fn(_render_rich(Rule(Text(heading, style="bold cyan"), align="left"), print_fn=print_fn))
    else:
        print_fn(f"\n== {heading} ==")


def _print_panel(
    title: str,
    body: str,
    print_fn: Callable[[str], None],
    *,
    style: str = "cyan",
) -> None:
    """Print a titled panel with literal text content (no Rich markup parsing)."""
    if HAS_RICH:
        panel = Panel(
            Text(body),
            title=Text(title, style=f"bold {style}"),
            title_align="left",
            border_style=style,
        )
        print_fn(_render_rich(panel, print_fn=print_fn))
    else:
        bar = "-" * max(len(title) + 8, 40)
        print_fn(f"\n--- {title} ---\n{body}\n{bar}")


def _print_table(
    title: str,
    columns: list[str],
    rows: list[list[str]],
    print_fn: Callable[[str], None],
) -> None:
    """Print a small table using Rich when installed, or aligned plain text otherwise."""
    if HAS_RICH:
        table = Table(title=Text(title, style="bold"), title_justify="left")
        for idx, col in enumerate(columns):
            table.add_column(Text(col), justify="right" if idx > 0 else "left")
        for row in rows:
            table.add_row(*[Text(cell) for cell in row])
        print_fn(_render_rich(table, print_fn=print_fn))
    else:
        widths = [max(len(col), *(len(r[i]) for r in rows)) if rows else len(col) for i, col in enumerate(columns)]
        lines = [title]
        header = "  ".join(col.ljust(widths[i]) if i == 0 else col.rjust(widths[i]) for i, col in enumerate(columns))
        sep = "  ".join("-" * widths[i] for i in range(len(columns)))
        lines.extend([header, sep])
        for r in rows:
            lines.append("  ".join(r[i].ljust(widths[i]) if i == 0 else r[i].rjust(widths[i]) for i in range(len(columns))))
        print_fn("\n".join(lines))


def _short_name_from_file_url(url: str) -> str:
    parsed = urlparse(url)
    path_str = unquote(parsed.path or "").replace("\\", "/").rstrip("/")
    if not path_str:
        return url
    return path_str.rsplit("/", 1)[-1] or path_str


def shorten_file_links(text: str) -> str:
    """Rewrite file:/// links in Markdown or plain text to short file names."""
    def _replace_md_link(match: re.Match[str]) -> str:
        label = match.group(1).strip()
        url = match.group(2)
        if not label or label.startswith("file://") or re.match(r"^[A-Za-z]:[/\\]", label) or label.startswith("/"):
            return _short_name_from_file_url(url)
        return label

    out = re.sub(r"\[([^\]]*)\]\((file://[^\s)]+)\)", _replace_md_link, text)

    def _replace_bare_url(match: re.Match[str]) -> str:
        raw = match.group(0)
        trimmed = raw.rstrip(".,;:")
        suffix = raw[len(trimmed):]
        return _short_name_from_file_url(trimmed) + suffix

    return re.sub(r"file:///[^\s)>\]\"'`]+", _replace_bare_url, out)


def _print_markdown(md_text: str, print_fn: Callable[[str], None]) -> None:
    """Render Markdown plan text with short file links (plain text without Rich)."""
    shortened = shorten_file_links(md_text)
    if HAS_RICH:
        print_fn(_render_rich(Markdown(shortened), print_fn=print_fn))
    else:
        print_fn(shortened)


def normalize_plan_choice(raw: str) -> str | None:
    """Parse go/change/stop choice (ignoring case/spaces; accepts g/c/s)."""
    return {
        "go": "go",
        "g": "go",
        "change": "change",
        "c": "change",
        "stop": "stop",
        "s": "stop",
    }.get(raw.strip().lower())


def normalize_yes_no(raw: str) -> bool | None:
    """Parse yes/no choice (ignoring case/spaces; accepts y/n). Never guesses."""
    val = raw.strip().lower()
    if val in ("yes", "y"):
        return True
    if val in ("no", "n"):
        return False
    return None


def format_pytest_pass_line(output: str) -> str:
    """Return a concise one-line summary for a passing pytest run."""
    m_passed = re.search(r"\b(\d+)\s+passed\b", output)
    if not m_passed:
        return "All tests passed"
    passed = int(m_passed.group(1))
    word = "test" if passed == 1 else "tests"
    m_skipped = re.search(r"\b(\d+)\s+skipped\b", output)
    if m_skipped:
        skipped = int(m_skipped.group(1))
        return f"{passed} {word} passed, {skipped} skipped"
    return f"{passed} {word} passed"


def format_eval_line(line: str) -> str | None:
    """Format one eval output line for screen display, or None to hide it."""
    if line.startswith("[done] "):
        m = re.match(
            r"^\[done\]\s+(.+?)\s*\|\s*(.+?)\s*\|\s*(.+?)\s*\|\s*trial\s+(\d+)\s*\|\s*"
            r"tp=(\d+)\s+fp=(\d+)\s+miss=(\d+)",
            line,
        )
        if m:
            task_id, _model, variant, trial, tp_s, fp_s, miss_s = m.groups()
            fp = int(fp_s)
            alarm_word = "false alarm" if fp == 1 else "false alarms"
            return f"{task_id} ({variant}, trial {trial}): {tp_s} found, {miss_s} missed, {fp} {alarm_word}"
        return line
    if line.startswith((
        "[error]",
        "[413]",
        "[daily_limit]",
        "Error:",
        "Warning:",
        "Failed runs",
        "  - ",
        "Interrupted",
        "Resume later",
        "Skipping provider",
        "  Skipping remaining",
    )):
        return line
    return None


def _append_agy_log(log_path: Path, header: str, content: str) -> None:
    """Append agy diagnostic output to results/loop/NAME/agy.log."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(f"=== {header} ===\n{content.rstrip()}\n\n")


def _call_agy(
    agy_path: str,
    *,
    mode: str,
    prompt_file: Path,
    run_fn: Callable[..., subprocess.CompletedProcess[str]],
    repo_root: Path,
    print_fn: Callable[[str], None],
    log_path: Path | None = None,
) -> tuple[dict[str, Any], str]:
    short_prompt = f"Read {prompt_file.as_posix()} and follow the instructions inside."
    cmd = [
        agy_path,
        "--mode",
        mode,
        "--output-format",
        "json",
        "--print-timeout",
        AGY_PRINT_TIMEOUT,
        "-p",
        short_prompt,
    ]
    res = run_fn(cmd, cwd=repo_root, stdin_devnull=True)
    if res.stderr and log_path is not None:
        _append_agy_log(log_path, f"agy {mode} stderr", res.stderr)
    if res.returncode != 0:
        if res.stderr:
            _print_literal(res.stderr.rstrip("\r\n"), print_fn)
        raise LoopError(
            f"agy exited with code {res.returncode}.",
            "Inspect agy stderr above, fix the problem, and rerun.",
        )
    try:
        return parse_agy_response(res.stdout, res.stderr)
    except LoopError:
        if res.stderr:
            _print_literal(res.stderr.rstrip("\r\n"), print_fn)
        raise


def _check_build_changes(
    run_fn: Callable[..., subprocess.CompletedProcess[str]],
    repo_root: Path,
    head_before: str,
    allowed_files: list[str],
    next_step: str = AFTER_BUILD_NEXT_STEP,
) -> list[str]:
    head_res = run_fn(["git", "rev-parse", "HEAD"], cwd=repo_root)
    if head_res.returncode != 0:
        raise LoopError(
            f"git rev-parse HEAD failed: {_format_cmd_output(head_res)}",
            next_step,
        )
    if head_res.stdout.strip() != head_before:
        raise LoopError(
            f"HEAD moved during build (was {head_before}, now {head_res.stdout.strip()}).",
            next_step,
        )

    status_res = run_fn(GIT_STATUS_CMD, cwd=repo_root)
    if status_res.returncode != 0:
        raise LoopError(
            f"git status failed: {_format_cmd_output(status_res)}",
            next_step,
        )
    changed = parse_porcelain_paths(status_res.stdout)
    if not changed:
        raise LoopError(
            "Build made no file changes.",
            "Review the job prompt and plan, then rerun.",
        )

    disallowed = [p for p in changed if not is_path_allowed(p, allowed_files)]
    if disallowed:
        raise LoopError(
            f"Changed or new file(s) outside allowed 'files': {', '.join(disallowed)}.",
            next_step,
        )
    return sorted(dict.fromkeys(changed))


def _parse_unified_diff_stats(diff_text: str) -> list[tuple[str, int, int]]:
    """Count added and removed lines per file from `git diff` output."""
    stats: list[tuple[str, int, int]] = []
    cur_file: str | None = None
    added = 0
    removed = 0
    in_hunk = False

    def _flush() -> None:
        if cur_file is not None:
            stats.append((cur_file, added, removed))

    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            _flush()
            in_hunk = False
            added = 0
            removed = 0
            m = re.match(r'^diff --git (?:"?a/(.+?)"?) (?:"?b/(.+?)"?)$', line)
            cur_file = m.group(2) if m else line[len("diff --git "):].strip()
            continue
        if cur_file is None:
            continue
        if line.startswith("@@ ") or line == "@@":
            in_hunk = True
            continue
        if in_hunk:
            if line.startswith("+"):
                added += 1
            elif line.startswith("-"):
                removed += 1
        else:
            if line.startswith((
                "+++ ",
                "--- ",
                "index ",
                "old mode ",
                "new mode ",
                "new file mode ",
                "deleted file mode ",
                "similarity index ",
                "dissimilarity index ",
                "rename from ",
                "rename to ",
                "copy from ",
                "copy to ",
                "Binary files ",
            )):
                continue
            if line.startswith("+"):
                added += 1
            elif line.startswith("-"):
                removed += 1
    _flush()
    return stats


def _build_diff_and_stats(
    run_fn: Callable[..., subprocess.CompletedProcess[str]],
    repo_root: Path,
) -> tuple[str, list[tuple[str, int, int]]]:
    diff_res = run_fn(["git", "diff"], cwd=repo_root)
    status_res = run_fn(GIT_STATUS_CMD, cwd=repo_root)
    parts: list[str] = []
    stats: list[tuple[str, int, int]] = []
    if diff_res.stdout.strip():
        diff_body = diff_res.stdout.rstrip("\n")
        parts.append(diff_body)
        stats.extend(_parse_unified_diff_stats(diff_body))
    for rel in parse_untracked_paths(status_res.stdout):
        full = repo_root / rel
        if full.is_file():
            content = full.read_text(encoding="utf-8", errors="replace")
            parts.append(f"=== New file: {rel} ===\n{content.rstrip()}")
            stats.append((rel, len(content.splitlines()), 0))
    return "\n\n".join(parts), stats


def _collect_full_diff(
    run_fn: Callable[..., subprocess.CompletedProcess[str]],
    repo_root: Path,
) -> str:
    diff_text, _ = _build_diff_and_stats(run_fn, repo_root)
    return diff_text


def run_loop(
    job: Job,
    *,
    evals_only: bool = False,
    repo_root: Path = PROJECT_ROOT,
    input_fn: Callable[[str], str] = input,
    print_fn: Callable[[str], None] = print,
    now_fn: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    sleep_fn: Callable[[float], None] = time.sleep,
    which_fn: Callable[[str], str | None] = shutil.which,
    run_fn: Callable[..., subprocess.CompletedProcess[str]] = _default_run,
    stream_fn: Callable[[list[str], Path, Callable[[str], None]], tuple[int, str]] | None = None,
    keep_awake_fn: Callable[[], Any] = keep_awake,
) -> int:
    """Execute the full loop (or steps 6-7 when evals_only or job.body is empty)."""
    loop_dir = repo_root / "results" / "loop" / job.name
    loop_dir.mkdir(parents=True, exist_ok=True)

    skip_to_evals = evals_only or not job.body.strip()
    pytest_result = "skipped"
    report_rel = f"results/reports/{job.name}.md"
    out_csvs: list[str] = []
    for entry in job.evals:
        for out_path in extract_arg_values(entry, "--out"):
            if out_path not in out_csvs:
                out_csvs.append(out_path)

    if stream_fn is None:
        stream_fn = lambda cmd, cwd, pf: _default_stream(cmd, cwd=cwd, print_fn=pf)

    agy_log_path = loop_dir / "agy.log"
    try:
        if skip_to_evals:
            _require_evals_only_state(run_fn, repo_root, [report_rel, *out_csvs])
        else:
            # --- Step 1: CHECK ---
            _print_step(1, "Check", print_fn)
            _require_clean_and_main(run_fn, repo_root)
            agy_path = which_fn("agy")
            if not agy_path:
                raise LoopError(
                    "'agy' CLI was not found on PATH.",
                    "Install agy or add it to PATH, then rerun.",
                )
            usage_res = run_fn([agy_path, "usage"], cwd=repo_root, stdin_devnull=True)
            usage_combined = "\n".join(p.strip() for p in (usage_res.stdout or "", usage_res.stderr or "") if p and p.strip())
            if usage_combined:
                _append_agy_log(agy_log_path, "agy usage", usage_combined)
            if usage_res.returncode != 0 and usage_combined:
                _print_literal(usage_combined, print_fn)

            # --- Steps 2 & 3: PLAN + PREDICT ---
            feedback = ""
            prediction = ""
            plan_text = ""
            while True:
                _print_step(2, "Plan", print_fn)
                plan_prompt_path = loop_dir / "plan_prompt.md"
                feedback_block = f"\n\n## User Feedback on Previous Plan\n{feedback}\n" if feedback else ""
                plan_prompt_path.write_text(
                    "Read the job below and explain in simple English:\n"
                    "1. What you will change.\n"
                    "2. Which files you will change.\n"
                    "3. One trade-off.\n\n"
                    "Do NOT edit any files.\n\n"
                    f"## Job: {job.title}\n"
                    f"Allowed files: {', '.join(job.files)}\n\n"
                    f"{job.body}\n"
                    f"{feedback_block}",
                    encoding="utf-8",
                )
                _, plan_text = _call_agy(
                    agy_path,
                    mode="plan",
                    prompt_file=plan_prompt_path,
                    run_fn=run_fn,
                    repo_root=repo_root,
                    print_fn=print_fn,
                    log_path=agy_log_path,
                )
                (loop_dir / "plan.md").write_text(plan_text, encoding="utf-8")
                _print_markdown(plan_text, print_fn)

                status_after_plan = run_fn(GIT_STATUS_CMD, cwd=repo_root)
                if status_after_plan.returncode != 0:
                    raise LoopError(
                        f"git status failed: {_format_cmd_output(status_after_plan)}",
                        "Check git state and rerun.",
                    )
                if status_after_plan.stdout.strip():
                    raise LoopError(
                        "Files were modified during PLAN mode.",
                        "Inspect git status and revert unwanted changes before rerunning.",
                    )

                if not prediction:
                    _print_step(3, "Predict", print_fn)
                    _print_panel(
                        "Question: Predict",
                        "What result do you expect and why?\nAllowed: any non-empty text",
                        print_fn,
                        style="yellow",
                    )
                    while not prediction:
                        ans = input_fn("Your prediction: ").strip()
                        if ans:
                            prediction = ans
                            (loop_dir / "prediction.txt").write_text(prediction + "\n", encoding="utf-8")
                        else:
                            _print_literal("Please enter a non-empty prediction.", print_fn)

                _print_panel(
                    "Question: Next Step",
                    "Approve the plan, ask for changes, or stop?\nAllowed: go (g), change (c), stop (s)",
                    print_fn,
                    style="yellow",
                )
                choice: str | None = None
                while choice is None:
                    choice = normalize_plan_choice(input_fn("Choose next step (go / change / stop): "))
                    if choice is None:
                        _print_literal("Unrecognised answer. Please enter go (g), change (c), or stop (s).", print_fn)
                if choice == "stop":
                    raise LoopError(
                        "Stopped by user after PLAN/PREDICT.",
                        "Edit the job file if needed and rerun when ready.",
                    )
                if choice == "change":
                    _print_panel(
                        "Question: Plan Feedback",
                        "What should change in the revised plan?\nAllowed: any non-empty text",
                        print_fn,
                        style="yellow",
                    )
                    fb = ""
                    while not fb:
                        fb = input_fn("Enter feedback for the revised plan: ").strip()
                        if not fb:
                            _print_literal("Please enter non-empty feedback.", print_fn)
                    feedback = fb
                    continue
                break

            # --- Step 4: BUILD ---
            _print_step(4, "Build", print_fn)
            head_before_res = run_fn(["git", "rev-parse", "HEAD"], cwd=repo_root)
            if head_before_res.returncode != 0:
                raise LoopError(
                    f"git rev-parse HEAD failed: {_format_cmd_output(head_before_res)}",
                    "Check git state and rerun.",
                )
            head_before = head_before_res.stdout.strip()

            build_prompt_path = loop_dir / "build_prompt.md"
            build_prompt_path.write_text(
                f"Implement the job below following the approved plan.\n"
                f"Only edit files inside: {', '.join(job.files)}\n"
                f"Do NOT run git or pytest.\n\n"
                f"## Job: {job.title}\n{job.body}\n\n"
                f"## Approved Plan\n{plan_text}\n",
                encoding="utf-8",
            )
            _call_agy(
                agy_path,
                mode="accept-edits",
                prompt_file=build_prompt_path,
                run_fn=run_fn,
                repo_root=repo_root,
                print_fn=print_fn,
                log_path=agy_log_path,
            )
            changed_files = _check_build_changes(run_fn, repo_root, head_before, job.files)

            pytest_res = run_fn([sys.executable, "-m", "pytest"], cwd=repo_root)
            pytest_out = (pytest_res.stdout or "") + (pytest_res.stderr or "")
            (loop_dir / "pytest.txt").write_text(pytest_out, encoding="utf-8")
            if pytest_res.returncode == 0:
                _print_literal(format_pytest_pass_line(pytest_out), print_fn)
            else:
                _print_literal(pytest_out.rstrip("\r\n"), print_fn)

            if pytest_res.returncode != 0:
                fix_prompt_path = loop_dir / "fix_prompt.md"
                fix_prompt_path.write_text(
                    "pytest failed after your changes. Fix the root cause once.\n"
                    "Never delete, skip, or weaken a test.\n"
                    f"Only edit files inside: {', '.join(job.files)}\n"
                    "Do NOT run git or pytest.\n\n"
                    f"## Job: {job.title}\n{job.body}\n\n"
                    f"## Approved Plan\n{plan_text}\n\n"
                    f"## pytest output\n{pytest_out}\n",
                    encoding="utf-8",
                )
                _call_agy(
                    agy_path,
                    mode="accept-edits",
                    prompt_file=fix_prompt_path,
                    run_fn=run_fn,
                    repo_root=repo_root,
                    print_fn=print_fn,
                    log_path=agy_log_path,
                )
                changed_files = _check_build_changes(run_fn, repo_root, head_before, job.files)

                pytest_res = run_fn([sys.executable, "-m", "pytest"], cwd=repo_root)
                pytest_out = (pytest_res.stdout or "") + (pytest_res.stderr or "")
                (loop_dir / "pytest_retry.txt").write_text(pytest_out, encoding="utf-8")
                if pytest_res.returncode == 0:
                    _print_literal(format_pytest_pass_line(pytest_out), print_fn)
                else:
                    _print_literal(pytest_out.rstrip("\r\n"), print_fn)
                    raise LoopError(
                        "pytest still failed after one fix attempt.",
                        AFTER_BUILD_NEXT_STEP,
                    )
                pytest_result = "passed (after 1 fix)"
            else:
                pytest_result = "passed"

            # --- Step 5: LEARN ---
            _print_step(5, "Learn", print_fn)
            diff_text, diff_stats = _build_diff_and_stats(run_fn, repo_root)
            diff_path = loop_dir / "diff.txt"
            diff_path.write_text(diff_text, encoding="utf-8")
            if diff_stats:
                _print_table(
                    "Changed files",
                    ["File", "Added", "Removed"],
                    [[rel, f"+{added}", f"-{removed}"] for rel, added, removed in diff_stats],
                    print_fn,
                )
            else:
                _print_literal("No diff lines found.", print_fn)
            _print_literal(f"Full diff saved to: {diff_path.as_posix()}", print_fn)

            learn_prompt_path = loop_dir / "learn_prompt.md"
            learn_prompt_path.write_text(
                f"Read the diff in {diff_path.as_posix()} and return ONLY a JSON object with keys "
                '"question", "answer", and "explanation" about one design choice in it.\n'
                "Do NOT edit any files.\n",
                encoding="utf-8",
            )
            _, learn_raw = _call_agy(
                agy_path,
                mode="plan",
                prompt_file=learn_prompt_path,
                run_fn=run_fn,
                repo_root=repo_root,
                print_fn=print_fn,
                log_path=agy_log_path,
            )
            (loop_dir / "learn_response.txt").write_text(learn_raw, encoding="utf-8")
            try:
                quiz = parse_learn_json(learn_raw)
            except LoopError:
                learn_retry_prompt = loop_dir / "learn_prompt_retry.md"
                learn_retry_prompt.write_text(
                    "Your previous reply was not valid JSON.\n"
                    f"Read the diff in {diff_path.as_posix()} and reply with ONLY a valid JSON object "
                    'containing non-empty string keys "question", "answer", and "explanation". '
                    "No markdown fences or extra text.\n"
                    "Do NOT edit any files.\n",
                    encoding="utf-8",
                )
                _, learn_raw_retry = _call_agy(
                    agy_path,
                    mode="plan",
                    prompt_file=learn_retry_prompt,
                    run_fn=run_fn,
                    repo_root=repo_root,
                    print_fn=print_fn,
                    log_path=agy_log_path,
                )
                (loop_dir / "learn_response_retry.txt").write_text(learn_raw_retry, encoding="utf-8")
                try:
                    quiz = parse_learn_json(learn_raw_retry)
                except LoopError as exc:
                    raise LoopError(exc.reason, AFTER_BUILD_NEXT_STEP) from exc

            _print_panel(
                "Question: Quiz",
                f"{quiz['question']}\nAllowed: any non-empty text",
                print_fn,
                style="yellow",
            )
            user_answer = ""
            while not user_answer:
                ans = input_fn("Your answer: ").strip()
                if ans:
                    user_answer = ans
                else:
                    _print_literal("Please enter a non-empty answer.", print_fn)
            _print_panel(
                "Quiz Answer & Explanation",
                f"Answer: {quiz['answer']}\n\nExplanation: {quiz['explanation']}",
                print_fn,
                style="green",
            )

            date_str = now_fn().astimezone().strftime("%Y-%m-%d")
            append_learning_entry(
                repo_root / "docs" / "LEARNING.md",
                date_str=date_str,
                title=job.title,
                prediction=prediction,
                question=quiz["question"],
                user_answer=user_answer,
                explanation=quiz["explanation"],
            )

            _print_panel(
                "Question: Commit",
                f"Commit {len(changed_files)} file(s) with message {job.commit_message!r}?\nAllowed: yes (y), no (n)",
                print_fn,
                style="yellow",
            )
            confirm: bool | None = None
            while confirm is None:
                confirm = normalize_yes_no(input_fn("Commit? (yes / no): "))
                if confirm is None:
                    _print_literal("Unrecognised answer. Please enter yes (y) or no (n).", print_fn)
            if not confirm:
                raise LoopError(
                    "Commit skipped because user did not answer 'yes'.",
                    AFTER_BUILD_NEXT_STEP,
                )

            add_res = run_fn(["git", "add", "--", *changed_files], cwd=repo_root)
            if add_res.returncode != 0:
                raise LoopError(
                    f"git add failed: {_format_cmd_output(add_res)}",
                    AFTER_BUILD_NEXT_STEP,
                )
            commit_res = run_fn(["git", "commit", "-m", job.commit_message], cwd=repo_root)
            if commit_res.returncode != 0:
                raise LoopError(
                    f"git commit failed: {_format_cmd_output(commit_res)}",
                    AFTER_BUILD_NEXT_STEP,
                )

        # --- Step 6: EVALS ---
        _print_step(6, "Evals", print_fn)
        eval_tables: list[str] = []
        with keep_awake_fn():
            for idx, entry in enumerate(job.evals, start=1):
                cmd = [sys.executable, "-m", "evals.run", *entry]
                waits = 0
                while True:
                    show_indented = False

                    def _eval_print(line: str) -> None:
                        nonlocal show_indented
                        if line.startswith(("  ", "\t")) and show_indented:
                            _print_literal(line, print_fn)
                            return
                        formatted = format_eval_line(line)
                        if formatted is not None:
                            _print_literal(formatted, print_fn)
                            show_indented = line.startswith(("[daily_limit]", "[error]", "Failed runs"))
                        else:
                            show_indented = False

                    rc, output = stream_fn(cmd, repo_root, _eval_print)
                    log_path = loop_dir / f"eval_{idx}.txt"
                    log_path.write_text(output, encoding="utf-8")

                    if rc == 0:
                        eval_tables.append(f"### Eval {idx}: `{' '.join(entry)}`\n\n```\n{extract_eval_tables(output)}\n```")
                        break
                    if rc == 3:
                        if not all_models_are_gemini(entry):
                            raise LoopError(
                                f"Eval {idx} stopped due to DailyLimitError (exit 3) for non-Gemini model(s).",
                                "Wait for provider quota reset and rerun with --evals-only.",
                            )
                        if waits >= MAX_LIMIT_WAITS:
                            raise LoopError(
                                f"Eval {idx} hit DailyLimitError after {MAX_LIMIT_WAITS} waits.",
                                "Rerun later with --evals-only once quota is available.",
                            )
                        now = now_fn()
                        target_la = next_la_midnight_plus_5(now)
                        wait_s = max(0.0, (target_la - now.astimezone(timezone.utc)).total_seconds())
                        restart_local = target_la.astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
                        _print_literal(
                            f"Daily limit reached. Waiting {wait_s:.0f}s (until {restart_local}) "
                            f"before retry {waits + 1}/{MAX_LIMIT_WAITS}...",
                            print_fn,
                        )
                        wait_until(target_la, now_fn=now_fn, sleep_fn=sleep_fn)
                        waits += 1
                        continue
                    raise LoopError(
                        f"Eval {idx} failed with exit code {rc}.",
                        f"Inspect {log_path.as_posix()} and rerun with --evals-only after fixing.",
                    )

        # --- Step 7: REPORT ---
        _print_step(7, "Report", print_fn)
        compare_outputs: list[str] = []
        for idx, entry in enumerate(job.compare, start=1):
            cmd = [sys.executable, str(repo_root / "scripts" / "compare.py"), *entry]
            cmp_res = run_fn(cmd, cwd=repo_root)
            cmp_text = (cmp_res.stdout or "") + (cmp_res.stderr or "")
            if cmp_res.returncode != 0:
                raise LoopError(
                    f"Compare {idx} failed with exit code {cmp_res.returncode}: {cmp_text.strip()}",
                    "Check the compare arguments and CSV files, then rerun.",
                )
            _print_literal(cmp_text.rstrip("\r\n"), print_fn)
            compare_outputs.append(f"### Compare {idx}: `{' '.join(entry)}`\n\n```\n{cmp_text.strip()}\n```")

        commit_res = run_fn(["git", "rev-parse", "--short", "HEAD"], cwd=repo_root)
        commit_hash = commit_res.stdout.strip() if commit_res.returncode == 0 else "unknown"

        report_rel = f"results/reports/{job.name}.md"
        report_path = repo_root / report_rel
        report_path.parent.mkdir(parents=True, exist_ok=True)
        sections = [
            f"# {job.title}",
            "",
            f"- **Commit:** `{commit_hash}`",
            f"- **pytest:** {pytest_result}",
            "",
            "## Eval Tables",
            "",
            "\n\n".join(eval_tables) if eval_tables else "(none)",
            "",
            "## Compare Output",
            "",
            "\n\n".join(compare_outputs) if compare_outputs else "(none)",
            "",
        ]
        report_path.write_text("\n".join(sections), encoding="utf-8")

        to_add = [report_rel, *out_csvs]
        add_res = run_fn(["git", "add", "--", *to_add], cwd=repo_root)
        if add_res.returncode != 0:
            raise LoopError(
                f"git add for report failed: {_format_cmd_output(add_res)}",
                "Inspect git status and commit the report and CSVs manually.",
            )
        staged_res = run_fn(["git", "diff", "--cached", "--quiet", "--", *to_add], cwd=repo_root)
        if staged_res.returncode == 0:
            _print_literal("Report and CSV files have no changes; skipping commit.", print_fn)
        elif staged_res.returncode == 1:
            commit_msg = f"Add {job.name} results"
            commit_res = run_fn(["git", "commit", "-m", commit_msg], cwd=repo_root)
            if commit_res.returncode != 0:
                raise LoopError(
                    f"git commit for report failed: {_format_cmd_output(commit_res)}",
                    "Inspect git status and commit the report and CSVs manually.",
                )
        else:
            raise LoopError(
                f"git diff --cached failed: {_format_cmd_output(staged_res)}",
                "Inspect git status and commit the report and CSVs manually.",
            )

        push_res = run_fn(["git", "push"], cwd=repo_root)
        push_failed = push_res.returncode != 0
        if push_failed:
            _print_literal(
                f"Warning: git push failed (exit {push_res.returncode}): {_format_cmd_output(push_res)}\n"
                "Your commit is saved locally. Push manually when ready.",
                print_fn,
            )

        finished_what = "Evals and report" if skip_to_evals else "Check, plan, predict, build, learn, evals, and report"
        final_next_step = (
            "Push the saved commit manually when ready."
            if push_failed
            else f"Open {report_rel} to review the results."
        )
        _print_panel(
            "Done",
            f"Finished: {finished_what}\n"
            f"Report: {report_rel}\n"
            f"Next step: {final_next_step}",
            print_fn,
            style="green",
        )
        return 0
    except KeyboardInterrupt:
        _print_literal(
            "Stopped: interrupted by user (Ctrl+C).\n"
            f"Next step: review any local changes, then resume with: "
            f"python scripts/loop.py {job.path.as_posix()} --evals-only",
            print_fn,
        )
        return 130
    except LoopError as exc:
        _print_literal(f"Stopped: {exc.reason}\nNext step: {exc.next_step}", print_fn)
        return 1


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = argparse.ArgumentParser(description="Run a job through check, plan, predict, build, learn, evals, and report.")
    parser.add_argument("job", type=Path, help="Path to jobs/NAME.md")
    parser.add_argument("--evals-only", action="store_true", help="Skip steps 1-5 and run evals + report only.")
    args = parser.parse_args(argv)
    try:
        job = parse_job_file(args.job)
    except KeyboardInterrupt:
        print(
            f"Stopped: interrupted by user (Ctrl+C).\n"
            f"Next step: resume with: python scripts/loop.py {args.job.as_posix()} --evals-only",
            file=sys.stderr,
        )
        return 130
    except LoopError as exc:
        print(f"Stopped: {exc.reason}\nNext step: {exc.next_step}", file=sys.stderr)
        return 1
    return run_loop(job, evals_only=args.evals_only)


if __name__ == "__main__":
    raise SystemExit(main())
