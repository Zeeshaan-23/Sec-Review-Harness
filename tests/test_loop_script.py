"""Unit tests for scripts/loop.py using fake agy, git, clock, and input."""

from __future__ import annotations

from contextlib import nullcontext
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
from typing import Any

import pytest

from scripts.loop import (
    Job,
    all_models_are_gemini,
    next_la_midnight_plus_5,
    parse_job_file,
    run_loop,
)


def _cp(stdout: str = "", stderr: str = "", returncode: int = 0) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


def _agy_ok(text: str) -> subprocess.CompletedProcess[str]:
    return _cp(stdout=json.dumps({"status": "SUCCESS", "result": text}))


def _make_job(tmp_path: Path, body: str = "Build the thing.") -> Job:
    job_path = tmp_path / "jobs" / "demo.md"
    job_path.parent.mkdir(parents=True, exist_ok=True)
    job_path.write_text(
        "---\n"
        "title: Demo Job\n"
        "commit_message: Add demo feature\n"
        "files:\n"
        "  - agent/\n"
        "  - tests/test_demo.py\n"
        "evals:\n"
        '  - ["--split", "dev", "--models", "gemini-lite", "--trials", "3", "--variant", "V4B", "--tasks", "D19", "--out", "results/v4.csv"]\n'
        "compare:\n"
        '  - ["--csv", "results/v4.csv", "--model", "gemini-3.5-flash-lite", "--a", "V4A", "--b", "V4B", "--tasks", "D19"]\n'
        "---\n"
        f"{body}\n",
        encoding="utf-8",
    )
    return parse_job_file(job_path)


def test_parse_job_file_and_v4b_evals_job() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    job = parse_job_file(repo_root / "jobs" / "v4b-evals.md")
    assert job.name == "v4b-evals"
    assert job.body == ""
    assert len(job.evals) == 2
    assert len(job.compare) == 2
    assert all_models_are_gemini(job.evals[0])
    assert all_models_are_gemini(job.evals[1])


def test_los_angeles_midnight_summer_and_winter() -> None:
    # Summer (PDT = UTC-7): next midnight 00:05 PDT is 07:05 UTC.
    summer_now = datetime(2026, 7, 15, 12, 0, 0, tzinfo=timezone.utc)
    summer_target = next_la_midnight_plus_5(summer_now)
    assert summer_target.utcoffset().total_seconds() == -7 * 3600
    assert summer_target.astimezone(timezone.utc) == datetime(2026, 7, 16, 7, 5, 0, tzinfo=timezone.utc)

    # Winter (PST = UTC-8): next midnight 00:05 PST is 08:05 UTC.
    winter_now = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)
    winter_target = next_la_midnight_plus_5(winter_now)
    assert winter_target.utcoffset().total_seconds() == -8 * 3600
    assert winter_target.astimezone(timezone.utc) == datetime(2026, 1, 16, 8, 5, 0, tzinfo=timezone.utc)


def test_dirty_tree_stops_immediately(tmp_path: Path) -> None:
    job = _make_job(tmp_path)
    out: list[str] = []

    def fake_run(cmd: list[str], cwd: Path, stdin_devnull: bool = False):
        if cmd == ["git", "status", "--porcelain"]:
            return _cp(stdout=" M agent/loop.py\n")
        raise AssertionError(f"unexpected command: {cmd}")

    rc = run_loop(
        job,
        repo_root=tmp_path,
        print_fn=out.append,
        which_fn=lambda _: "fake-agy",
        run_fn=fake_run,
        keep_awake_fn=nullcontext,
    )
    assert rc == 1
    assert any("not clean" in line for line in out)


def test_file_outside_allowed_files_stops(tmp_path: Path) -> None:
    job = _make_job(tmp_path)
    out: list[str] = []
    status_calls = 0

    def fake_run(cmd: list[str], cwd: Path, stdin_devnull: bool = False):
        nonlocal status_calls
        if cmd == ["git", "status", "--porcelain"]:
            status_calls += 1
            if status_calls <= 2:
                return _cp(stdout="")
            return _cp(stdout=" M agent/foo.py\n?? secret/outside.txt\n")
        if cmd == ["git", "branch", "--show-current"]:
            return _cp(stdout="main\n")
        if cmd == ["git", "rev-parse", "HEAD"]:
            return _cp(stdout="abc123\n")
        if cmd[0] == "fake-agy":
            if cmd[1] == "usage":
                return _cp(stdout="usage ok")
            return _agy_ok("plan or build ok")
        raise AssertionError(f"unexpected command: {cmd}")

    inputs = iter(["expect better recall", "go"])
    rc = run_loop(
        job,
        repo_root=tmp_path,
        input_fn=lambda _: next(inputs),
        print_fn=out.append,
        which_fn=lambda _: "fake-agy",
        run_fn=fake_run,
        keep_awake_fn=nullcontext,
    )
    assert rc == 1
    assert any("outside allowed" in line and "secret/outside.txt" in line for line in out)


def test_failed_fix_stops_after_one_retry(tmp_path: Path) -> None:
    job = _make_job(tmp_path)
    out: list[str] = []
    status_calls = 0
    pytest_calls = 0
    build_calls = 0

    def fake_run(cmd: list[str], cwd: Path, stdin_devnull: bool = False):
        nonlocal status_calls, pytest_calls, build_calls
        if cmd == ["git", "status", "--porcelain"]:
            status_calls += 1
            return _cp(stdout="") if status_calls <= 2 else _cp(stdout=" M agent/foo.py\n")
        if cmd == ["git", "branch", "--show-current"]:
            return _cp(stdout="main\n")
        if cmd == ["git", "rev-parse", "HEAD"]:
            return _cp(stdout="abc123\n")
        if cmd[0] == "fake-agy":
            if cmd[1] == "usage":
                return _cp(stdout="usage ok")
            if "accept-edits" in cmd:
                build_calls += 1
            return _agy_ok("ok")
        if "-m" in cmd and "pytest" in cmd:
            pytest_calls += 1
            return _cp(stdout="1 failed\n", returncode=1)
        raise AssertionError(f"unexpected command: {cmd}")

    inputs = iter(["expect recall up", "go"])
    rc = run_loop(
        job,
        repo_root=tmp_path,
        input_fn=lambda _: next(inputs),
        print_fn=out.append,
        which_fn=lambda _: "fake-agy",
        run_fn=fake_run,
        keep_awake_fn=nullcontext,
    )
    assert rc == 1
    assert build_calls == 2  # initial build + 1 fix
    assert pytest_calls == 2
    assert any("still failed after one fix attempt" in line for line in out)


def test_no_commit_without_yes(tmp_path: Path) -> None:
    job = _make_job(tmp_path)
    out: list[str] = []
    commands: list[list[str]] = []
    status_calls = 0

    def fake_run(cmd: list[str], cwd: Path, stdin_devnull: bool = False):
        nonlocal status_calls
        commands.append(cmd)
        if cmd == ["git", "status", "--porcelain"]:
            status_calls += 1
            return _cp(stdout="") if status_calls <= 2 else _cp(stdout=" M agent/foo.py\n")
        if cmd == ["git", "branch", "--show-current"]:
            return _cp(stdout="main\n")
        if cmd == ["git", "rev-parse", "HEAD"]:
            return _cp(stdout="abc123\n")
        if cmd == ["git", "diff"]:
            return _cp(stdout="diff --git a/agent/foo.py b/agent/foo.py\n+x = 1\n")
        if cmd[0] == "fake-agy":
            if cmd[1] == "usage":
                return _cp(stdout="usage ok")
            if "learn_prompt.md" in " ".join(cmd):
                return _agy_ok(json.dumps({"question": "Why x?", "answer": "Because y.", "explanation": "Good trade-off."}))
            return _agy_ok("Plan text")
        if "-m" in cmd and "pytest" in cmd:
            return _cp(stdout="1 passed\n", returncode=0)
        raise AssertionError(f"unexpected command: {cmd}")

    inputs = iter(["expect recall up", "go", "my quiz answer", "no"])
    rc = run_loop(
        job,
        repo_root=tmp_path,
        input_fn=lambda _: next(inputs),
        print_fn=out.append,
        now_fn=lambda: datetime(2026, 7, 15, 12, 0, 0, tzinfo=timezone.utc),
        which_fn=lambda _: "fake-agy",
        run_fn=fake_run,
        keep_awake_fn=nullcontext,
    )
    assert rc == 1
    assert not any(c[:2] == ["git", "commit"] for c in commands)
    assert (tmp_path / "docs" / "LEARNING.md").is_file()
    learning = (tmp_path / "docs" / "LEARNING.md").read_text(encoding="utf-8")
    assert "expect recall up" in learning
    assert "my quiz answer" in learning
    assert any("did not answer 'yes'" in line for line in out)


def test_limit_wait_then_resume_and_report(tmp_path: Path) -> None:
    job = _make_job(tmp_path, body="")
    out: list[str] = []
    slept: list[float] = []
    commands: list[list[str]] = []
    eval_calls = 0

    def fake_stream(cmd: list[str], cwd: Path, print_fn):
        nonlocal eval_calls
        eval_calls += 1
        if eval_calls == 1:
            return 3, "[daily_limit] quota hit\n"
        return 0, "=== Whole-app tasks (D19) on notes-a ===\nmodel row\n"

    def fake_run(cmd: list[str], cwd: Path, stdin_devnull: bool = False):
        commands.append(cmd)
        if "compare.py" in " ".join(cmd):
            return _cp(stdout="Verdict: V4B has higher recall than V4A\n")
        if cmd == ["git", "rev-parse", "--short", "HEAD"]:
            return _cp(stdout="deadbee\n")
        if cmd[:2] in (["git", "add"], ["git", "commit"], ["git", "push"]):
            return _cp(stdout="ok\n")
        raise AssertionError(f"unexpected command: {cmd}")

    now = datetime(2026, 7, 15, 12, 0, 0, tzinfo=timezone.utc)
    rc = run_loop(
        job,
        repo_root=tmp_path,
        print_fn=out.append,
        now_fn=lambda: now,
        sleep_fn=slept.append,
        run_fn=fake_run,
        stream_fn=fake_stream,
        keep_awake_fn=nullcontext,
    )
    assert rc == 0
    assert eval_calls == 2
    assert len(slept) == 1
    # 2026-07-15 12:00 UTC -> 2026-07-16 07:05 UTC = 19h 5m = 68700s
    assert slept[0] == pytest.approx(68700.0)
    report = (tmp_path / "results" / "reports" / "demo.md").read_text(encoding="utf-8")
    assert "deadbee" in report
    assert "Whole-app tasks (D19)" in report
    assert "Verdict: V4B has higher recall than V4A" in report
    assert ["git", "commit", "-m", "Add demo results"] in commands
    assert ["git", "push"] in commands
