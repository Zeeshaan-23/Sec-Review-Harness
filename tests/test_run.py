"""Unit tests for evals/run.py using fake LLM clients (no network)."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any

import pytest

from agent.llm import DailyLimitError, LLMClient, LLMResponse, PROVIDERS
from agent.loop import AgentConfig, run_agent
from agent.schema import GroundTruthBug, Task
from evals.run import (
    CSV_COLUMNS,
    compute_summary_stats,
    format_summary_table,
    main,
    run_eval,
)


class _ScriptedClient(LLMClient):
    """Offline fake LLMClient returning scripted responses or raising scripted errors."""

    def __init__(
        self,
        *,
        provider: str,
        model: str,
        trial: int,
        responses: list[LLMResponse | Exception],
        cache_dir: Path | None = None,
    ) -> None:
        super().__init__(
            provider=provider,
            model=model,
            api_key="fake",
            cache_dir=cache_dir,
            trial=trial,
            max_retries=1,
        )
        self._responses = list(responses)
        self.calls = 0

    def _send(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        temperature: float,
    ) -> LLMResponse:
        self.calls += 1
        item = self._responses.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


class _Http413Error(Exception):
    def __init__(self) -> None:
        super().__init__("413 Request Entity Too Large")
        self.status_code = 413


def _make_eval_repo(tmp_path: Path) -> Path:
    target = tmp_path / "targets" / "mini"
    target.mkdir(parents=True)
    (target / "a.js").write_text("const secret = 'abc123';\n", encoding="utf-8")
    (target / "b.js").write_text("const token = 'xyz789';\n", encoding="utf-8")

    tasks_dev = tmp_path / "tasks" / "dev"
    tasks_dev.mkdir(parents=True)
    (tasks_dev / "T1.yaml").write_text(
        "id: T1\nsplit: dev\ntarget: targets/mini\nscope:\n  - a.js\nground_truth:\n"
        "  - id: B1\n    vuln_class: hardcoded_secret\n    file: a.js\n    line_start: 1\n    line_end: 1\n",
        encoding="utf-8",
    )
    (tasks_dev / "T2.yaml").write_text(
        "id: T2\nsplit: dev\ntarget: targets/mini\nscope:\n  - b.js\nground_truth:\n"
        "  - id: B2\n    vuln_class: hardcoded_secret\n    file: b.js\n    line_start: 1\n    line_end: 1\n",
        encoding="utf-8",
    )
    (tasks_dev / "T_ALL.yaml").write_text(
        "id: T_ALL\nsplit: dev\ntarget: targets/mini\nscope: []\nground_truth:\n"
        "  - id: B1\n    vuln_class: hardcoded_secret\n    file: a.js\n    line_start: 1\n    line_end: 1\n"
        "  - id: B2\n    vuln_class: hardcoded_secret\n    file: b.js\n    line_start: 1\n    line_end: 1\n",
        encoding="utf-8",
    )
    return tmp_path


def _submit_resp(findings: list[dict[str, Any]], *, tokens_in: int = 10, tokens_out: int = 5) -> LLMResponse:
    return LLMResponse(
        text="submitting",
        tool_calls=[{"id": "s1", "name": "submit_findings", "args": {"findings": findings}}],
        input_tokens=tokens_in,
        output_tokens=tokens_out,
    )


def _read_csv(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def test_run_eval_row_count_and_resume_with_dirty_commit_warning(tmp_path: Path, capsys) -> None:
    repo = _make_eval_repo(tmp_path)
    out_csv = tmp_path / "results.csv"
    factory_calls: list[tuple[str, int]] = []

    def factory(provider: str, trial: int) -> LLMClient:
        factory_calls.append((provider, trial))
        return _ScriptedClient(
            provider=provider,
            model=PROVIDERS[provider]["model"],
            trial=trial,
            responses=[_submit_resp([]) for _ in range(10)],
        )

    rows, failed = run_eval(
        split="dev",
        models=["gemini-lite", "groq"],
        trials=2,
        variant="V2",
        task_ids=["T1", "T2"],
        out_csv=out_csv,
        repo_root=repo,
        client_factory=factory,
        traces_dir=tmp_path / "traces",
    )
    assert failed == []
    assert len(rows) == 8  # 2 tasks x 2 models x 2 trials
    with out_csv.open("r", encoding="utf-8", newline="") as fh:
        assert csv.DictReader(fh).fieldnames == CSV_COLUMNS
    # Empty findings -> precision is empty string, recall is 0.0
    assert rows[0]["precision"] == ""
    assert float(rows[0]["recall"]) == 0.0

    # Rewrite first row's git_commit to trigger mismatch warning on resume.
    with out_csv.open("r", encoding="utf-8", newline="") as fh:
        all_rows = list(csv.DictReader(fh))
    all_rows[0]["git_commit"] = "deadbeef"
    with out_csv.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=CSV_COLUMNS)
        w.writeheader()
        w.writerows(all_rows)

    capsys.readouterr()
    client_calls: list[int] = []

    def resume_factory(provider: str, trial: int) -> LLMClient:
        c = _ScriptedClient(
            provider=provider,
            model=PROVIDERS[provider]["model"],
            trial=trial,
            responses=[],
        )
        client_calls.append(c.calls)
        return c

    resumed_rows, _ = run_eval(
        split="dev",
        models=["gemini-lite", "groq"],
        trials=2,
        variant="V2",
        task_ids=["T1", "T2"],
        out_csv=out_csv,
        repo_root=repo,
        client_factory=resume_factory,
        traces_dir=tmp_path / "traces",
    )
    assert len(resumed_rows) == 8
    out = capsys.readouterr().out
    assert "Warning:" in out
    assert "deadbeef" in out
    assert "[skip]" in out


def test_run_eval_daily_limit_skips_only_that_provider(tmp_path: Path, capsys) -> None:
    repo = _make_eval_repo(tmp_path)
    out_csv = tmp_path / "results.csv"

    def factory(provider: str, trial: int) -> LLMClient:
        if provider == "gemini-lite":
            return _ScriptedClient(
                provider=provider,
                model=PROVIDERS[provider]["model"],
                trial=trial,
                responses=[DailyLimitError("daily quota hit")],
            )
        return _ScriptedClient(
            provider=provider,
            model=PROVIDERS[provider]["model"],
            trial=trial,
            responses=[_submit_resp([]), _submit_resp([])],
        )

    rows, failed = run_eval(
        split="dev",
        models=["gemini-lite", "groq"],
        trials=1,
        variant="V2",
        task_ids=["T1", "T2"],
        out_csv=out_csv,
        repo_root=repo,
        client_factory=factory,
        traces_dir=tmp_path / "traces",
    )
    assert failed == []
    # Only groq wrote 2 rows; gemini-lite wrote none.
    assert len(rows) == 2
    assert {r["provider"] for r in rows} == {"groq"}
    out = capsys.readouterr().out
    assert "Skipping remaining runs for 'gemini-lite'" in out
    assert "Resume later" in out


def test_run_eval_http_413_writes_empty_score_row(tmp_path: Path) -> None:
    repo = _make_eval_repo(tmp_path)
    out_csv = tmp_path / "results.csv"

    def factory(provider: str, trial: int) -> LLMClient:
        return _ScriptedClient(
            provider=provider,
            model=PROVIDERS[provider]["model"],
            trial=trial,
            responses=[_Http413Error()],
        )

    rows, failed = run_eval(
        split="dev",
        models=["groq"],
        trials=1,
        variant="V2",
        task_ids=["T1"],
        out_csv=out_csv,
        repo_root=repo,
        client_factory=factory,
        traces_dir=tmp_path / "traces",
    )
    assert failed == []
    assert len(rows) == 1
    assert rows[0]["stop_reason"] == "request_too_large"
    assert rows[0]["tp"] == ""
    assert rows[0]["fp"] == ""
    assert rows[0]["misses"] == ""
    assert rows[0]["precision"] == ""
    assert rows[0]["recall"] == ""


def test_cli_refuses_heldout_without_flag(capsys) -> None:
    rc = main(["--split", "heldout", "--models", "groq"])
    assert rc == 1
    assert "--i-am-done-tuning" in capsys.readouterr().err


def test_v1_vs_v2_verifier_behavior(tmp_path: Path) -> None:
    repo = _make_eval_repo(tmp_path)
    good = {
        "vuln_class": "hardcoded_secret",
        "file": "a.js",
        "line_start": 1,
        "line_end": 1,
        "evidence": "const secret = 'abc123';",
        "severity": "high",
        "explanation": "hardcoded secret",
    }
    bad = {
        "vuln_class": "sql_injection",
        "file": "nonexistent.js",
        "line_start": 1,
        "line_end": 1,
        "evidence": "db.query(x)",
        "severity": "critical",
        "explanation": "invented",
    }
    task = Task(id="T1", split="dev", target="targets/mini", scope=["a.js"])

    # V1 (use_verifier=False): keeps both findings, no retry, fabricated=1, rate=0.5.
    c_v1 = _ScriptedClient(
        provider="groq",
        model="m",
        trial=1,
        responses=[_submit_resp([good, bad])],
    )
    r_v1 = run_agent(
        task,
        c_v1,
        AgentConfig(use_verifier=False, repo_root=repo, traces_dir=tmp_path / "t1"),
    )
    assert c_v1.calls == 1
    assert len(r_v1.findings) == 2
    assert r_v1.fabricated_count == 1
    assert r_v1.fabrication_rate == pytest.approx(0.5)

    # V2 (use_verifier=True): retries once, drops bad finding, keeps good.
    c_v2 = _ScriptedClient(
        provider="groq",
        model="m",
        trial=1,
        responses=[_submit_resp([good, bad]), _submit_resp([good, bad])],
    )
    r_v2 = run_agent(
        task,
        c_v2,
        AgentConfig(use_verifier=True, repo_root=repo, traces_dir=tmp_path / "t2"),
    )
    assert c_v2.calls == 2
    assert len(r_v2.findings) == 1
    assert r_v2.fabricated_count == 1
    assert r_v2.fabrication_rate == pytest.approx(0.5)


def test_summary_pooled_metrics_incomplete_and_whole_app_separate() -> None:
    bug = GroundTruthBug(id="B1", vuln_class="xss", file="a.js", line_start=1, line_end=1)
    t1 = Task(id="T1", split="dev", target="x", scope=["a.js"], ground_truth=[bug])
    t2 = Task(id="T2", split="dev", target="x", scope=["b.js"], ground_truth=[bug])
    t_all = Task(id="T_ALL", split="dev", target="x", scope=[], ground_truth=[bug])

    rows = [
        # Trial 1 complete: pooled tp=2, fp=1, misses=1 -> recall=2/3, precision=2/3
        {"task": "T1", "model": "m", "variant": "V2", "trial": "1", "tp": "1", "fp": "0", "misses": "1", "fabrication_rate": "0.0", "steps": "2", "tokens": "100", "latency_s": "1.0"},
        {"task": "T2", "model": "m", "variant": "V2", "trial": "1", "tp": "1", "fp": "1", "misses": "0", "fabrication_rate": "0.5", "steps": "4", "tokens": "200", "latency_s": "3.0"},
        # Trial 2 complete: pooled tp=1, fp=0, misses=2 -> recall=1/3, precision=1.0
        {"task": "T1", "model": "m", "variant": "V2", "trial": "2", "tp": "1", "fp": "0", "misses": "0", "fabrication_rate": "0.0", "steps": "2", "tokens": "100", "latency_s": "2.0"},
        {"task": "T2", "model": "m", "variant": "V2", "trial": "2", "tp": "0", "fp": "0", "misses": "2", "fabrication_rate": "0.0", "steps": "2", "tokens": "100", "latency_s": "2.0"},
        # Trial 3 incomplete (only T1 present) -> must be excluded from averages!
        {"task": "T1", "model": "m", "variant": "V2", "trial": "3", "tp": "0", "fp": "0", "misses": "1", "fabrication_rate": "0.0", "steps": "1", "tokens": "50", "latency_s": "0.5"},
        # Whole-app task T_ALL (kept separate)
        {"task": "T_ALL", "model": "m", "variant": "V2", "trial": "1", "tp": "2", "fp": "0", "misses": "0", "fabrication_rate": "0.0", "steps": "5", "tokens": "500", "latency_s": "4.0"},
    ]

    scoped_stats = compute_summary_stats(rows, [t1, t2], group_name="Scoped tasks", expected_trials=[1, 2, 3])
    assert len(scoped_stats) == 1
    s = scoped_stats[0]
    assert s.complete_trials == [1, 2]
    assert s.incomplete_trials == [3]
    # Pooled recalls: 2/3 and 1/3 -> mean 0.5
    assert s.recall_values == pytest.approx([2 / 3, 1 / 3])
    # Pooled precisions: 2/3 and 1.0 -> mean 5/6
    assert s.precision_values == pytest.approx([2 / 3, 1.0])

    table = format_summary_table(rows, [t1, t2, t_all], expected_trials=[1, 2, 3])
    assert "Scoped tasks (T1, T2)" in table
    assert "Whole-app tasks (T_ALL)" in table
    assert "incomplete trials excluded from averages: 3" in table


def _add_clean_task(repo: Path) -> None:
    (repo / "tasks" / "dev" / "T_CLEAN.yaml").write_text(
        "id: T_CLEAN\nsplit: dev\ntarget: targets/mini\nscope: []\nground_truth: []\n",
        encoding="utf-8",
    )


def test_clean_task_scores_every_finding_as_false_positive(tmp_path: Path, capsys) -> None:
    repo = _make_eval_repo(tmp_path)
    _add_clean_task(repo)
    finding = (
        '[{"vuln_class": "hardcoded_secret", "file": "a.js", "line_start": 1, "line_end": 1, '
        '"evidence": "const secret = \'abc123\';", "severity": "high", "explanation": "x"}]'
    )

    def factory(provider: str, trial: int) -> LLMClient:
        # One reply per file (a.js, b.js): trial 1 raises one false alarm, trial 2 none.
        first = finding if trial == 1 else "[]"
        return _ScriptedClient(
            provider=provider,
            model=PROVIDERS[provider]["model"],
            trial=trial,
            responses=[LLMResponse(text=first), LLMResponse(text="[]")],
        )

    rows, failed = run_eval(
        split="dev",
        models=["gemini-lite"],
        trials=2,
        variant="V0S",
        task_ids=["T_CLEAN"],
        out_csv=tmp_path / "clean.csv",
        repo_root=repo,
        client_factory=factory,
        traces_dir=tmp_path / "traces",
    )
    assert failed == []
    assert [(r["tp"], r["fp"], r["misses"], r["recall"]) for r in rows] == [
        ("0", "1", "0", ""),
        ("0", "0", "0", ""),
    ]
    out = capsys.readouterr().out
    assert "Clean tasks (T_CLEAN)" in out
    assert "0.500 (0.000-1.000)" in out
    assert "Whole-app tasks" not in out
    assert "Recall" not in out


def test_clean_rows_do_not_change_recall_or_precision_tables() -> None:
    bug = GroundTruthBug(id="B1", vuln_class="xss", file="a.js", line_start=1, line_end=1)
    whole = Task(id="T_ALL", split="dev", target="x", scope=[], ground_truth=[bug])
    clean = Task(id="T_CLEAN", split="dev", target="y", scope=[])
    base = {"model": "m", "variant": "V3", "trial": "1", "steps": "1", "tokens": "10", "latency_s": "1.0", "fabrication_rate": "0.0"}
    rows = [
        {**base, "task": "T_ALL", "tp": "1", "fp": "0", "misses": "0"},
        {**base, "task": "T_CLEAN", "tp": "0", "fp": "7", "misses": "0"},
    ]
    table = format_summary_table(rows, [whole, clean], expected_trials=[1])
    whole_part, clean_part = table.split("=== Clean tasks")
    assert whole_part.count("1.000 (1.000-1.000)") == 2  # recall and precision untouched
    assert "7.000 (7.000-7.000)" in clean_part


@pytest.mark.parametrize("variant", ["V0", "V1", "V2"])
def test_variants_naming_target_are_skipped_on_clean_tasks(tmp_path: Path, capsys, variant: str) -> None:
    repo = _make_eval_repo(tmp_path)
    _add_clean_task(repo)

    def factory(provider: str, trial: int) -> LLMClient:
        return _ScriptedClient(
            provider=provider, model=PROVIDERS[provider]["model"], trial=trial, responses=[]
        )

    rows, failed = run_eval(
        split="dev",
        models=["gemini-lite"],
        trials=1,
        variant=variant,
        task_ids=["T_CLEAN"],
        out_csv=tmp_path / "clean.csv",
        repo_root=repo,
        client_factory=factory,
        traces_dir=tmp_path / "traces",
    )
    assert rows == [] and failed == []
    assert "folder name" in capsys.readouterr().out


@pytest.mark.parametrize("variant", ["V0", "V1", "V2"])
def test_neutral_clean_target_is_run_but_revealing_one_is_skipped(
    tmp_path: Path, capsys, variant: str
) -> None:
    for task_id, name in (("C1", "catercart-fixed"), ("C2", "notes-b")):
        target = tmp_path / "targets" / name
        target.mkdir(parents=True)
        (target / "a.py").write_text("x = 1\n", encoding="utf-8")
        tasks_dev = tmp_path / "tasks" / "dev"
        tasks_dev.mkdir(parents=True, exist_ok=True)
        (tasks_dev / f"{task_id}.yaml").write_text(
            f"id: {task_id}\nsplit: dev\ntarget: targets/{name}\nscope: []\nground_truth: []\n",
            encoding="utf-8",
        )

    def factory(provider: str, trial: int) -> LLMClient:
        reply = LLMResponse(text="[]") if variant == "V0" else _submit_resp([])
        return _ScriptedClient(
            provider=provider, model=PROVIDERS[provider]["model"], trial=trial, responses=[reply]
        )

    rows, failed = run_eval(
        split="dev",
        models=["gemini-lite"],
        trials=1,
        variant=variant,
        out_csv=tmp_path / "clean.csv",
        repo_root=tmp_path,
        client_factory=factory,
        traces_dir=tmp_path / "traces",
    )
    assert failed == []
    assert [(r["task"], r["fp"]) for r in rows] == [("C2", "0")]
    out = capsys.readouterr().out
    assert "[skip] C1" in out
    assert "Clean tasks (C2) on notes-b" in out


def test_summary_never_pools_two_apps() -> None:
    bug = GroundTruthBug(id="B1", vuln_class="xss", file="a.js", line_start=1, line_end=1)
    tasks = [
        Task(id=f"{kind}{n}", split="dev", target=f"targets/app{n}", scope=scope, ground_truth=truth)
        for kind, scope, truth in (("S", ["a.js"], [bug]), ("W", [], [bug]), ("C", [], []))
        for n in (1, 2)
    ]
    base = {"model": "m", "variant": "V3", "trial": "1", "steps": "1", "tokens": "10",
            "latency_s": "1.0", "fabrication_rate": "0.0"}
    # App 1 finds everything and app 2 finds nothing, so a pooled table would show 0.500.
    rows = [
        {**base, "task": t.id, "tp": str(int(bool(t.ground_truth) and t.id.endswith("1"))), "fp": "0",
         "misses": str(int(bool(t.ground_truth) and t.id.endswith("2")))}
        for t in tasks
    ]
    table = format_summary_table(rows, tasks, expected_trials=[1])
    for label, kind in (("Scoped tasks", "S"), ("Whole-app tasks", "W"), ("Clean tasks", "C")):
        for n in (1, 2):
            assert f"=== {label} ({kind}{n}) on app{n} ===" in table
    assert "0.500" not in table


def test_main_exit_codes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import evals.run as run_mod

    repo = _make_eval_repo(tmp_path)
    orig_run_eval = run_mod.run_eval
    monkeypatch.setattr(
        run_mod,
        "run_eval",
        lambda **kwargs: orig_run_eval(**{**kwargs, "repo_root": repo, "traces_dir": tmp_path / "traces"}),
    )

    def _run_case(name: str, factory, models: str = "gemini-lite", tasks: str = "T1") -> int:
        out_csv = tmp_path / f"{name}.csv"
        monkeypatch.setattr(run_mod, "get_client", factory)
        return main(
            ["--split", "dev", "--models", models, "--trials", "1", "--variant", "V2", "--tasks", tasks, "--out", str(out_csv)]
        )

    # 0 = every requested run has a row
    rc0 = _run_case(
        "ok",
        lambda p, trial=1: _ScriptedClient(
            provider=p, model=PROVIDERS[p]["model"], trial=trial, responses=[_submit_resp([])]
        ),
    )
    assert rc0 == 0

    # 3 = stopped by DailyLimitError (wins over 4)
    def limit_and_nokey(p: str, trial: int = 1):
        if p == "groq":
            return None
        return _ScriptedClient(
            provider=p, model=PROVIDERS[p]["model"], trial=trial, responses=[DailyLimitError("daily quota")]
        )

    assert _run_case("limit", limit_and_nokey, models="gemini-lite,groq") == 3

    # 4 = provider skipped (no key)
    assert _run_case("nokey", lambda p, trial=1: None) == 4

    # 4 = some runs failed
    assert (
        _run_case(
            "fail",
            lambda p, trial=1: _ScriptedClient(
                provider=p, model=PROVIDERS[p]["model"], trial=trial, responses=[RuntimeError("boom")]
            ),
        )
        == 4
    )

    # 130 = interrupted with Ctrl+C (wins over 3 and 4)
    def ctrlc_after_limit(p: str, trial: int = 1):
        if p == "gemini-lite":
            return _ScriptedClient(
                provider=p, model=PROVIDERS[p]["model"], trial=trial, responses=[DailyLimitError("daily quota")]
            )
        return _ScriptedClient(
            provider=p, model=PROVIDERS[p]["model"], trial=trial, responses=[KeyboardInterrupt()]
        )

    assert _run_case("ctrlc", ctrlc_after_limit, models="gemini-lite,groq") == 130

