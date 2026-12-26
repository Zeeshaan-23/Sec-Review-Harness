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
    _build_diff_and_stats,
    _check_build_changes,
    _collect_full_diff,
    _default_stream,
    all_models_are_gemini,
    format_eval_line,
    format_pytest_pass_line,
    next_la_midnight_plus_5,
    normalize_plan_choice,
    normalize_yes_no,
    parse_job_file,
    run_loop,
    shorten_file_links,
    wait_until,
)
import scripts.loop as loop_mod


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
    combined_ok = "\n".join(out)
    assert "Step 6 of 7: Evals" in combined_ok
    assert "Step 7 of 7: Report" in combined_ok
    assert "Step 1 of 7: Check" not in combined_ok
    assert "results/reports/demo.md" in combined_ok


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
    combined = "\n".join(out)
    assert "1 failed: AssertionError" in combined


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
    combined = "\n".join(out)
    assert "1 test passed" in combined
    assert "+x = 1" not in combined
    assert "agent/foo.py" in combined
    assert "diff.txt" in combined
    assert "usage ok" not in combined
    assert "usage ok" in (tmp_path / "results" / "loop" / "demo" / "agy.log").read_text(encoding="utf-8")
    assert "Quiz Answer & Explanation" in combined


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
    combined = "\n".join(out)
    assert "Waiting" in combined
    assert "results/reports/demo.md" in combined


def _make_full_loop_fake_run(
    tmp_path: Path,
    commands: list[list[str]],
    *,
    agy_usage_rc: int = 0,
    agy_usage_out: str = "usage: 80% left",
    agy_usage_err: str = "",
    agy_stderr: str = "agy stderr note",
    plan_text: str = "Plan with [loop.py](file:///D:/repo/scripts/loop.py) and [red]tag[/red].",
    pytest_stdout: str = "171 passed, 2 warnings in 1.23s\n",
    pytest_rc: int = 0,
):
    status_calls = 0

    def fake_run(cmd: list[str], cwd: Path, stdin_devnull: bool = False):
        nonlocal status_calls
        commands.append(cmd)
        if cmd == GIT_STATUS_CMD:
            status_calls += 1
            if status_calls <= 2:
                return _cp(stdout="")
            return _cp(stdout=" M agent/foo.py\n?? tests/test_demo.py\n")
        if cmd == ["git", "branch", "--show-current"]:
            return _cp(stdout="main\n")
        if cmd == ["git", "rev-parse", "HEAD"]:
            return _cp(stdout="abc123\n")
        if cmd == ["git", "rev-parse", "--short", "HEAD"]:
            return _cp(stdout="abc1234\n")
        if cmd == ["git", "diff"]:
            return _cp(
                stdout=(
                    "diff --git a/agent/foo.py b/agent/foo.py\n"
                    "index 1111111..2222222 100644\n"
                    "--- a/agent/foo.py\n"
                    "+++ b/agent/foo.py\n"
                    "@@ -1,2 +1,3 @@\n"
                    "-old_secret_line = 1\n"
                    "+new_secret_line = 2\n"
                    "+another_line = 3\n"
                )
            )
        if cmd[:4] == ["git", "diff", "--cached", "--quiet"]:
            return _cp(returncode=1)
        if cmd[:2] in (["git", "add"], ["git", "commit"], ["git", "push"]):
            return _cp(stdout="ok\n")
        if "compare.py" in " ".join(cmd):
            return _cp(stdout="Verdict: ok [brackets]\n")
        if cmd[0] == "fake-agy":
            if cmd[1] == "usage":
                return _cp(stdout=agy_usage_out, stderr=agy_usage_err, returncode=agy_usage_rc)
            joined = " ".join(cmd)
            if "learn_prompt" in joined:
                return _cp(
                    stdout=json.dumps({
                        "status": "SUCCESS",
                        "result": json.dumps({
                            "question": "Why [brackets]?",
                            "answer": "Safety [/bold].",
                            "explanation": "Literal [text] never breaks output.",
                        }),
                    }),
                    stderr=agy_stderr,
                )
            return _cp(stdout=json.dumps({"status": "SUCCESS", "result": plan_text}), stderr=agy_stderr)
        if "-m" in cmd and "pytest" in cmd:
            return _cp(stdout=pytest_stdout, returncode=pytest_rc)
        raise AssertionError(f"unexpected command: {cmd}")

    return fake_run


def test_choice_helpers_ignore_case_and_spaces_and_never_guess() -> None:
    assert normalize_plan_choice("  G ") == "go"
    assert normalize_plan_choice("Go") == "go"
    assert normalize_plan_choice(" c\t") == "change"
    assert normalize_plan_choice("CHANGE") == "change"
    assert normalize_plan_choice("s") == "stop"
    assert normalize_plan_choice(" Stop ") == "stop"
    assert normalize_plan_choice("maybe") is None
    assert normalize_plan_choice("") is None

    assert normalize_yes_no("  Y ") is True
    assert normalize_yes_no("Yes") is True
    assert normalize_yes_no(" n\n") is False
    assert normalize_yes_no("NO") is False
    assert normalize_yes_no("yep") is None
    assert normalize_yes_no("maybe") is None
    assert normalize_yes_no("") is None


def test_unknown_yes_no_asks_again_and_y_commits(tmp_path: Path) -> None:
    job = _make_job(tmp_path)
    new_test = tmp_path / "tests" / "test_demo.py"
    new_test.parent.mkdir(parents=True, exist_ok=True)
    new_test.write_text("def test_a():\n    assert True\n", encoding="utf-8")

    commands: list[list[str]] = []
    out: list[str] = []
    # Unknown plan choice "x", then " G "; unknown commit choice "maybe", then "  Y ".
    inputs = iter(["expect better recall", "x", " G ", "my answer", "maybe", "  Y "])
    rc = run_loop(
        job,
        repo_root=tmp_path,
        input_fn=lambda _: next(inputs),
        print_fn=out.append,
        now_fn=lambda: datetime(2026, 7, 15, 12, 0, 0, tzinfo=timezone.utc),
        which_fn=lambda _: "fake-agy",
        run_fn=_make_full_loop_fake_run(tmp_path, commands),
        stream_fn=lambda cmd, cwd, pf: (
            pf("[done] D19 | gemini-3.5-flash-lite | V4B | trial 1 | tp=2 fp=1 miss=3 stop=done steps=5 tokens=100"),
            0,
            "=== Whole-app tasks (D19) on notes-a ===\nok\n",
        )[1:],
        keep_awake_fn=nullcontext,
    )
    assert rc == 0
    assert any(c[:2] == ["git", "commit"] and c[3] == job.commit_message for c in commands)
    combined = "\n".join(out)
    # Re-prompted on unknown answers
    assert combined.count("Unrecognised answer") == 2
    # All 7 step headings shown
    for num, name in [(1, "Check"), (2, "Plan"), (3, "Predict"), (4, "Build"), (5, "Learn"), (6, "Evals"), (7, "Report")]:
        assert f"Step {num} of 7: {name}" in combined
    # Plan links shortened, original saved
    assert "file:///" not in combined
    assert "loop.py" in combined
    assert "file:///" in (tmp_path / "results" / "loop" / "demo" / "plan.md").read_text(encoding="utf-8")
    # Passing pytest prints one concise line
    assert "171 tests passed" in combined
    # Raw diff is not printed, table with counts + new file + diff path is printed
    assert "old_secret_line" not in combined
    assert "new_secret_line" not in combined
    assert "agent/foo.py" in combined
    assert "+2" in combined
    assert "-1" in combined
    assert "tests/test_demo.py" in combined
    assert "diff.txt" in combined
    # agy usage/stderr hidden on success, saved in agy.log
    assert "usage: 80% left" not in combined
    assert "agy stderr note" not in combined
    agy_log = (tmp_path / "results" / "loop" / "demo" / "agy.log").read_text(encoding="utf-8")
    assert "usage: 80% left" in agy_log
    assert "agy stderr note" in agy_log
    # Plain-English eval line printed
    assert "D19 (V4B, trial 1): 2 found, 3 missed, 1 false alarm" in combined
    # Separate quiz panels and final done panel
    assert "Question: Quiz" in combined
    assert "Quiz Answer & Explanation" in combined
    assert "results/reports/demo.md" in combined


def test_n_does_not_commit(tmp_path: Path) -> None:
    job = _make_job(tmp_path)
    commands: list[list[str]] = []
    out: list[str] = []
    inputs = iter(["expect recall up", "go", "my answer", " N "])
    rc = run_loop(
        job,
        repo_root=tmp_path,
        input_fn=lambda _: next(inputs),
        print_fn=out.append,
        now_fn=lambda: datetime(2026, 7, 15, 12, 0, 0, tzinfo=timezone.utc),
        which_fn=lambda _: "fake-agy",
        run_fn=_make_full_loop_fake_run(tmp_path, commands),
        keep_awake_fn=nullcontext,
    )
    assert rc == 1
    assert not any(c[:2] == ["git", "commit"] for c in commands)
    assert any("Commit skipped" in line for line in out)


def test_agy_failure_prints_stderr_and_usage(tmp_path: Path) -> None:
    job = _make_job(tmp_path)
    commands: list[list[str]] = []
    out: list[str] = []

    def fake_run(cmd: list[str], cwd: Path, stdin_devnull: bool = False):
        commands.append(cmd)
        if cmd == GIT_STATUS_CMD:
            return _cp(stdout="")
        if cmd == ["git", "branch", "--show-current"]:
            return _cp(stdout="main\n")
        if cmd[0] == "fake-agy" and cmd[1] == "usage":
            return _cp(stdout="usage out fail", stderr="usage err [boom]", returncode=1)
        if cmd[0] == "fake-agy":
            return _cp(stdout="", stderr="plan failed [bad]", returncode=2)
        raise AssertionError(f"unexpected command: {cmd}")

    rc = run_loop(
        job,
        repo_root=tmp_path,
        input_fn=lambda _: "stop",
        print_fn=out.append,
        which_fn=lambda _: "fake-agy",
        run_fn=fake_run,
        keep_awake_fn=nullcontext,
    )
    assert rc == 1
    combined = "\n".join(out)
    assert "usage err [boom]" in combined
    assert "plan failed [bad]" in combined
    agy_log = (tmp_path / "results" / "loop" / "demo" / "agy.log").read_text(encoding="utf-8")
    assert "usage err [boom]" in agy_log
    assert "plan failed [bad]" in agy_log


def test_works_without_rich(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(loop_mod, "HAS_RICH", False)
    job = _make_job(tmp_path)
    new_test = tmp_path / "tests" / "test_demo.py"
    new_test.parent.mkdir(parents=True, exist_ok=True)
    new_test.write_text("assert True\n", encoding="utf-8")

    commands: list[list[str]] = []
    out: list[str] = []
    inputs = iter(["expect recall up", "g", "my answer", "y"])
    rc = run_loop(
        job,
        repo_root=tmp_path,
        input_fn=lambda _: next(inputs),
        print_fn=out.append,
        now_fn=lambda: datetime(2026, 7, 15, 12, 0, 0, tzinfo=timezone.utc),
        which_fn=lambda _: "fake-agy",
        run_fn=_make_full_loop_fake_run(tmp_path, commands),
        stream_fn=lambda cmd, cwd, pf: (0, "=== Whole-app tasks (D19) on notes-a ===\nok\n"),
        keep_awake_fn=nullcontext,
    )
    assert rc == 0
    combined = "\n".join(out)
    assert "== Step 2 of 7: Plan ==" in combined
    assert "Changed files" in combined
    assert "agent/foo.py" in combined
    assert "tests/test_demo.py" in combined
    assert "171 tests passed" in combined
    assert "file:///" not in combined
    assert "old_secret_line" not in combined
    assert "results/reports/demo.md" in combined


def test_shorten_file_links_and_eval_and_pytest_formatters() -> None:
    assert shorten_file_links("[loop.py](file:///D:/Sec-Review-Harness/scripts/loop.py)") == "loop.py"
    assert shorten_file_links("[scripts/loop.py](file:///D:/Sec-Review-Harness/scripts/loop.py#L10-L20)") == "scripts/loop.py"
    assert shorten_file_links("See file:///D:/Sec-Review-Harness/scripts/loop.py.") == "See loop.py."
    assert shorten_file_links("[D:/a/b.py](file:///D:/a/b.py)") == "b.py"
    assert shorten_file_links("[web](https://example.com)") == "[web](https://example.com)"

    assert format_pytest_pass_line("171 passed in 3.21s") == "171 tests passed"
    assert format_pytest_pass_line("1 passed in 0.10s") == "1 test passed"
    assert format_pytest_pass_line("10 passed, 2 skipped in 1.0s") == "10 tests passed, 2 skipped"
    assert format_pytest_pass_line("") == "All tests passed"

    assert (
        format_eval_line("[done] D19 | gemini-3.5-flash-lite | V4B | trial 2 | tp=3 fp=0 miss=1 stop=done steps=4 tokens=500")
        == "D19 (V4B, trial 2): 3 found, 1 missed, 0 false alarms"
    )
    assert format_eval_line("[skip] D19 | m | V4B | trial 1") is None
    assert format_eval_line("=== Whole-app tasks ===") is None
    assert format_eval_line("[error] D19 failed [boom]") == "[error] D19 failed [boom]"
    assert format_eval_line("[daily_limit] gemini: quota") == "[daily_limit] gemini: quota"


def test_build_diff_and_stats_counts_modified_and_new_files(tmp_path: Path) -> None:
    new_file = tmp_path / "agent" / "new.py"
    new_file.parent.mkdir(parents=True, exist_ok=True)
    new_file.write_text("a = 1\nb = 2\nc = 3\n", encoding="utf-8")

    def fake_run(cmd: list[str], cwd: Path, stdin_devnull: bool = False):
        if cmd == ["git", "diff"]:
            return _cp(
                stdout=(
                    "diff --git a/agent/old.py b/agent/old.py\n"
                    "--- a/agent/old.py\n"
                    "+++ b/agent/old.py\n"
                    "@@ -1 +1,2 @@\n"
                    "-x = 1\n"
                    "+x = 2\n"
                    "+y = 3\n"
                )
            )
        if cmd == GIT_STATUS_CMD:
            return _cp(stdout=" M agent/old.py\n?? agent/new.py\n")
        raise AssertionError(f"unexpected command: {cmd}")

    diff_text, stats = _build_diff_and_stats(fake_run, tmp_path)
    assert "=== New file: agent/new.py ===" in diff_text
    assert stats == [("agent/old.py", 2, 1), ("agent/new.py", 3, 0)]
