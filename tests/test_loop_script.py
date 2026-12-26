"""Unit tests for scripts/loop.py using fake agy, git, clock, and input."""

from __future__ import annotations

from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import subprocess

import pytest

from scripts.loop import (
    AFTER_BUILD_NEXT_STEP,
    GIT_STATUS_CMD,
    Job,
    _collect_full_diff,
    _default_stream,
    _check_build_changes,
    all_models_are_gemini,
    next_la_midnight_plus_5,
    parse_job_file,
    run_loop,
    wait_until,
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


def test_default_stream_sets_unbuffered_utf8_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, object] = {}

    class _FakeProc:
        stdout = io.StringIO("line1\nline2\n")

        def wait(self) -> int:
            return 0

    def _fake_popen(cmd, cwd, env, stdout, stderr, text, encoding, errors):
        captured["env"] = env
        captured["cwd"] = cwd
        return _FakeProc()

    monkeypatch.setattr(subprocess, "Popen", _fake_popen)
    monkeypatch.setenv("KEEP_ME", "yes")
    lines: list[str] = []
    rc, output = _default_stream(["python", "-c", "print('hi')"], cwd=tmp_path, print_fn=lines.append)
    assert rc == 0
    assert lines == ["line1", "line2"]
    assert output == "line1\nline2\n"
    env = captured["env"]
    assert isinstance(env, dict)
    assert env["PYTHONUNBUFFERED"] == "1"
    assert env["PYTHONIOENCODING"] == "utf-8"
    assert env["KEEP_ME"] == "yes"
    assert env is not os.environ


def test_new_folder_files_checked_and_diffed_in_real_git_repo(tmp_path: Path) -> None:
    def _git(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", *args],
            cwd=tmp_path,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            check=True,
        )

    _git("init", "-b", "main")
    _git("config", "user.email", "test@example.com")
    _git("config", "user.name", "Test User")
    (tmp_path / "README.md").write_text("init\n", encoding="utf-8")
    _git("add", "README.md")
    _git("commit", "-m", "init")
    head_before = _git("rev-parse", "HEAD").stdout.strip()

    def _run_real(cmd: list[str], cwd: Path, stdin_devnull: bool = False):
        return subprocess.run(
            cmd,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            check=False,
        )

    # Create a new untracked folder with a nested allowed file and a nested disallowed file.
    nested_ok = tmp_path / "agent" / "sub" / "ok.py"
    nested_ok.parent.mkdir(parents=True)
    nested_ok.write_text("x = 1\n", encoding="utf-8")

    nested_bad = tmp_path / "other_dir" / "bad.py"
    nested_bad.parent.mkdir(parents=True)
    nested_bad.write_text("y = 2\n", encoding="utf-8")

    # Diff must contain both files individually.
    diff_text = _collect_full_diff(_run_real, tmp_path)
    assert "=== New file: agent/sub/ok.py ===" in diff_text
    assert "=== New file: other_dir/bad.py ===" in diff_text

    # Checking against ["agent/"] must catch other_dir/bad.py.
    with pytest.raises(Exception, match="other_dir/bad.py"):
        _check_build_changes(_run_real, tmp_path, head_before, ["agent/"])

    # Remove the disallowed file; now only agent/sub/ok.py is returned by name.
    nested_bad.unlink()
    changed = _check_build_changes(_run_real, tmp_path, head_before, ["agent/"])
    assert changed == ["agent/sub/ok.py"]


def test_dirty_tree_stops_and_shows_stdout_and_stderr(tmp_path: Path) -> None:
    job = _make_job(tmp_path)
    out: list[str] = []

    def fake_run(cmd: list[str], cwd: Path, stdin_devnull: bool = False):
        if cmd == GIT_STATUS_CMD:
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

    # Also verify failed git commands show both stdout and stderr.
    out2: list[str] = []

    def fake_fail(cmd: list[str], cwd: Path, stdin_devnull: bool = False):
        return _cp(stdout="out detail", stderr="err detail", returncode=128)

    rc2 = run_loop(
        job,
        repo_root=tmp_path,
        print_fn=out2.append,
        which_fn=lambda _: "fake-agy",
        run_fn=fake_fail,
        keep_awake_fn=nullcontext,
    )
    assert rc2 == 1
    combined = "\n".join(out2)
    assert "out detail" in combined
    assert "err detail" in combined


def test_evals_only_branch_and_allowed_files(tmp_path: Path) -> None:
    job = _make_job(tmp_path, body="Build body present.")
    out: list[str] = []

    # Non-main branch stops.
    def wrong_branch(cmd: list[str], cwd: Path, stdin_devnull: bool = False):
        if cmd == ["git", "branch", "--show-current"]:
            return _cp(stdout="feature\n")
        raise AssertionError(f"unexpected command: {cmd}")

    rc = run_loop(job, evals_only=True, repo_root=tmp_path, print_fn=out.append, run_fn=wrong_branch, keep_awake_fn=nullcontext)
    assert rc == 1
    assert any("expected 'main'" in line for line in out)

    # Unexpected changed file stops.
    out.clear()

    def unexpected_file(cmd: list[str], cwd: Path, stdin_devnull: bool = False):
        if cmd == ["git", "branch", "--show-current"]:
            return _cp(stdout="main\n")
        if cmd == GIT_STATUS_CMD:
            return _cp(stdout=" M results/v4.csv\n M agent/oops.py\n")
        raise AssertionError(f"unexpected command: {cmd}")

    rc = run_loop(job, evals_only=True, repo_root=tmp_path, print_fn=out.append, run_fn=unexpected_file, keep_awake_fn=nullcontext)
    assert rc == 1
    assert any("agent/oops.py" in line for line in out)

    # Allowed CSV + report passes check and proceeds to step 6.
    out.clear()

    def allowed_only(cmd: list[str], cwd: Path, stdin_devnull: bool = False):
        if cmd == ["git", "branch", "--show-current"]:
            return _cp(stdout="main\n")
        if cmd == GIT_STATUS_CMD:
            return _cp(stdout=" M results/v4.csv\n?? results/reports/demo.md\n")
        if "compare.py" in " ".join(cmd):
            return _cp(stdout="ok\n")
        if cmd == ["git", "rev-parse", "--short", "HEAD"]:
            return _cp(stdout="abc1234\n")
        if cmd[:4] == ["git", "diff", "--cached", "--quiet"]:
            return _cp(returncode=1)
        if cmd[:2] in (["git", "add"], ["git", "commit"], ["git", "push"]):
            return _cp(stdout="ok\n")
        raise AssertionError(f"unexpected command: {cmd}")

    rc = run_loop(
        job,
        evals_only=True,
        repo_root=tmp_path,
        print_fn=out.append,
        run_fn=allowed_only,
        stream_fn=lambda cmd, cwd, pf: (0, "=== Whole-app tasks (D19) on notes-a ===\nok\n"),
        keep_awake_fn=nullcontext,
    )
    assert rc == 0


def test_file_outside_allowed_files_stops(tmp_path: Path) -> None:
    job = _make_job(tmp_path)
    out: list[str] = []
    status_calls = 0

    def fake_run(cmd: list[str], cwd: Path, stdin_devnull: bool = False):
        nonlocal status_calls
        if cmd == GIT_STATUS_CMD:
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
    assert any(AFTER_BUILD_NEXT_STEP in line for line in out)


def test_failed_fix_prompt_contents_and_prediction_saved(tmp_path: Path) -> None:
    job = _make_job(tmp_path, body="Add input validation.")
    out: list[str] = []
    status_calls = 0
    pytest_calls = 0
    build_calls = 0

    def fake_run(cmd: list[str], cwd: Path, stdin_devnull: bool = False):
        nonlocal status_calls, pytest_calls, build_calls
        if cmd == GIT_STATUS_CMD:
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
                return _agy_ok("fixed")
            return _agy_ok("Approved plan details here.")
        if "-m" in cmd and "pytest" in cmd:
            pytest_calls += 1
            return _cp(stdout="1 failed: AssertionError\n", returncode=1)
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
    assert build_calls == 2
    assert pytest_calls == 2
    fix_prompt = (tmp_path / "results" / "loop" / "demo" / "fix_prompt.md").read_text(encoding="utf-8")
    assert "Demo Job" in fix_prompt
    assert "Add input validation." in fix_prompt
    assert "Approved plan details here." in fix_prompt
    assert "1 failed: AssertionError" in fix_prompt
    assert "never delete, skip, or weaken a test" in fix_prompt.lower()
    assert (tmp_path / "results" / "loop" / "demo" / "prediction.txt").read_text(encoding="utf-8").strip() == "expect recall up"
    assert any(AFTER_BUILD_NEXT_STEP in line for line in out)


def test_learn_json_retry_empty_answer_and_no_commit_without_yes(tmp_path: Path) -> None:
    job = _make_job(tmp_path)
    out: list[str] = []
    commands: list[list[str]] = []
    status_calls = 0
    learn_calls = 0

    def fake_run(cmd: list[str], cwd: Path, stdin_devnull: bool = False):
        nonlocal status_calls, learn_calls
        commands.append(cmd)
        if cmd == GIT_STATUS_CMD:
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
            joined = " ".join(cmd)
            if "learn_prompt" in joined:
                learn_calls += 1
                if learn_calls == 1:
                    return _agy_ok("not json at all")
                return _agy_ok(json.dumps({"question": "Why x?", "answer": "Because y.", "explanation": "Good trade-off."}))
            return _agy_ok("Plan text")
        if "-m" in cmd and "pytest" in cmd:
            return _cp(stdout="1 passed\n", returncode=0)
        raise AssertionError(f"unexpected command: {cmd}")

    # Includes an empty quiz answer before "my quiz answer".
    inputs = iter(["expect recall up", "go", "   ", "my quiz answer", "no"])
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
    assert learn_calls == 2
    assert any("non-empty answer" in line for line in out)
    assert not any(c[:2] == ["git", "commit"] for c in commands)
    assert any(AFTER_BUILD_NEXT_STEP in line for line in out)
    learning = (tmp_path / "docs" / "LEARNING.md").read_text(encoding="utf-8")
    assert "expect recall up" in learning
    assert "my quiz answer" in learning


def test_wait_until_sleeps_in_60s_steps_and_handles_clock_jump() -> None:
    now = datetime(2026, 7, 15, 12, 0, 0, tzinfo=timezone.utc)
    target = now + timedelta(seconds=150)
    sleeps: list[float] = []

    def fake_sleep(seconds: float) -> None:
        nonlocal now
        sleeps.append(seconds)
        # Simulate laptop sleep jumping the clock ahead on the second step.
        if len(sleeps) == 2:
            now = target + timedelta(seconds=5)
        else:
            now = now + timedelta(seconds=seconds)

    wait_until(target, now_fn=lambda: now, sleep_fn=fake_sleep)
    assert sleeps == [60.0, 60.0]


def test_ctrl_c_returns_130_without_traceback(tmp_path: Path) -> None:
    job = _make_job(tmp_path, body="")
    out: list[str] = []

    def fake_run(cmd: list[str], cwd: Path, stdin_devnull: bool = False):
        if cmd == ["git", "branch", "--show-current"]:
            return _cp(stdout="main\n")
        if cmd == GIT_STATUS_CMD:
            return _cp(stdout="")
        raise AssertionError(f"unexpected command: {cmd}")

    def fake_stream(cmd: list[str], cwd: Path, print_fn):
        raise KeyboardInterrupt()

    rc = run_loop(
        job,
        repo_root=tmp_path,
        print_fn=out.append,
        run_fn=fake_run,
        stream_fn=fake_stream,
        keep_awake_fn=nullcontext,
    )
    assert rc == 130
    combined = "\n".join(out)
    assert "Ctrl+C" in combined
    assert "--evals-only" in combined


def test_limit_wait_resume_and_skip_unchanged_report_commit(tmp_path: Path) -> None:
    job = _make_job(tmp_path, body="")
    out: list[str] = []
    slept: list[float] = []
    commands: list[list[str]] = []
    eval_calls = 0
    now = datetime(2026, 7, 15, 12, 0, 0, tzinfo=timezone.utc)

    def fake_sleep(seconds: float) -> None:
        nonlocal now
        slept.append(seconds)
        now = now + timedelta(seconds=seconds)

    def fake_stream(cmd: list[str], cwd: Path, print_fn):
        nonlocal eval_calls
        eval_calls += 1
        if eval_calls == 1:
            return 3, "[daily_limit] quota hit\n"
        return 0, "=== Whole-app tasks (D19) on notes-a ===\nmodel row\n"

    def fake_run(cmd: list[str], cwd: Path, stdin_devnull: bool = False):
        commands.append(cmd)
        if cmd == ["git", "branch", "--show-current"]:
            return _cp(stdout="main\n")
        if cmd == GIT_STATUS_CMD:
            return _cp(stdout="")
        if "compare.py" in " ".join(cmd):
            return _cp(stdout="Verdict: V4B has higher recall than V4A\n")
        if cmd == ["git", "rev-parse", "--short", "HEAD"]:
            return _cp(stdout="deadbee\n")
        if cmd[:4] == ["git", "diff", "--cached", "--quiet"]:
            return _cp(returncode=0)  # nothing changed -> skip commit, still push
        if cmd[:2] in (["git", "add"], ["git", "push"]):
            return _cp(stdout="ok\n")
        raise AssertionError(f"unexpected command: {cmd}")

    rc = run_loop(
        job,
        repo_root=tmp_path,
        print_fn=out.append,
        now_fn=lambda: now,
        sleep_fn=fake_sleep,
        run_fn=fake_run,
        stream_fn=fake_stream,
        keep_awake_fn=nullcontext,
    )
    assert rc == 0
    assert eval_calls == 2
    assert all(0 < s <= 60.0 for s in slept)
    assert sum(slept) == pytest.approx(68700.0)
    assert not any(c[:2] == ["git", "commit"] for c in commands)
    assert ["git", "push"] in commands
