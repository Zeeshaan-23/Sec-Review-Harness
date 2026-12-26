"""Unit tests for agent/split.py (variant V3) and evals/run.py routing."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agent.llm import DailyLimitError, LLMClient, LLMResponse, PROVIDERS
from agent.loop import AgentConfig, RunResult
from agent.prompts import FILE_SYSTEM_PROMPT
from agent.schema import Task, VulnClass
from agent.split import run_split, should_review_file
import evals.run as eval_run


class _SplitFakeClient(LLMClient):
    def __init__(
        self,
        responses: list[LLMResponse | Exception],
        cache_dir: Path | None = None,
    ) -> None:
        super().__init__(
            provider="fake",
            model="fake-model",
            api_key="fake",
            cache_dir=cache_dir,
            max_retries=1,
        )
        self._responses = list(responses)
        self.recorded_messages: list[list[dict[str, Any]]] = []

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.0,
    ) -> LLMResponse:
        # Preserve scripted latency_s directly.
        self.recorded_messages.append(json.loads(json.dumps(messages)))
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def _send(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        temperature: float,
    ) -> LLMResponse:
        raise AssertionError("chat() is overridden")


def _make_repo(tmp_path: Path) -> tuple[Path, Task]:
    target = tmp_path / "targets" / "app"
    (target / "routes").mkdir(parents=True)
    (target / "public").mkdir(parents=True)
    (target / "routes" / "a.js").write_text("const secret = 'aaa';\nconst k = 'bbb';\n", encoding="utf-8")
    (target / "routes" / "b.js").write_text("const other = 'ccc';\n", encoding="utf-8")
    (target / "package.json").write_text('{"name": "app"}\n', encoding="utf-8")
    # Skipped file types
    (target / "README.md").write_text("# readme\n", encoding="utf-8")
    (target / "notes.txt").write_text("notes\n", encoding="utf-8")
    (target / "public" / "style.css").write_text("body{}\n", encoding="utf-8")
    (target / "public" / "logo.png").write_bytes(b"\x89PNG\x00\x01")
    (target / ".gitignore").write_text("node_modules/\n", encoding="utf-8")
    (target / ".env.example").write_text("KEY=example\n", encoding="utf-8")

    task = Task(
        id="TASK_UNIQUE_999",
        split="dev",
        target="targets/app",
        scope=[],
    )
    return tmp_path, task


def _submit(findings: list[dict[str, Any]], *, tokens_in: int = 10, tokens_out: int = 5, latency_s: float = 1.0) -> LLMResponse:
    return LLMResponse(
        text="submit",
        tool_calls=[{"id": "s1", "name": "submit_findings", "args": {"findings": findings}}],
        input_tokens=tokens_in,
        output_tokens=tokens_out,
        latency_s=latency_s,
    )


def test_file_system_prompt_and_should_review_file() -> None:
    for vc in VulnClass:
        assert vc.value in FILE_SYSTEM_PROMPT
    assert "submit_findings" in FILE_SYSTEM_PROMPT

    assert should_review_file("routes/orders.js") is True
    assert should_review_file("views/item.ejs") is True
    assert should_review_file("package.json") is True
    assert should_review_file("requirements.txt") is True

    assert should_review_file("README.md") is False
    assert should_review_file("notes.txt") is False
    assert should_review_file("public/style.css") is False
    assert should_review_file("public/logo.png") is False
    assert should_review_file(".gitignore") is False
    assert should_review_file(".env.example") is False


def test_run_split_fresh_conv_no_task_id_merge_and_totals(tmp_path: Path) -> None:
    repo_root, task = _make_repo(tmp_path)

    # Reviewable sorted order: package.json, routes/a.js, routes/b.js
    f_a1 = {
        "vuln_class": "hardcoded_secret",
        "file": "routes/a.js",
        "line_start": 1,
        "line_end": 1,
        "evidence": "const secret = 'aaa';",
        "severity": "high",
        "explanation": "First secret.",
    }
    f_a1_same_review_dup = {
        "vuln_class": "hardcoded_secret",
        "file": "routes/a.js",
        "line_start": 1,
        "line_end": 1,
        "evidence": "const secret = 'aaa';",
        "severity": "high",
        "explanation": "Second finding in SAME review (must NOT be merged).",
    }
    f_a1_cross_review_dup = {
        "vuln_class": "hardcoded_secret",
        "file": "routes/a.js",
        "line_start": 1,
        "line_end": 1,
        "evidence": "const secret = 'aaa';",
        "severity": "high",
        "explanation": "Duplicate from LATER review (must be dropped, keep first).",
    }
    f_bad = {
        "vuln_class": "sql_injection",
        "file": "routes/b.js",
        "line_start": 1,
        "line_end": 1,
        "evidence": "db.query(invented)",
        "severity": "high",
        "explanation": "Bad citation.",
    }

    client = _SplitFakeClient(
        [
            # package.json
            _submit([], tokens_in=10, tokens_out=5, latency_s=1.0),
            # routes/a.js: two overlapping findings in the same review -> BOTH kept
            _submit([f_a1, f_a1_same_review_dup], tokens_in=20, tokens_out=10, latency_s=2.0),
            # routes/b.js: cross-review dup of routes/a.js:1 (dropped) + bad citation (retry once then dropped)
            _submit([f_a1_cross_review_dup, f_bad], tokens_in=30, tokens_out=10, latency_s=3.0),
            _submit([f_a1_cross_review_dup, f_bad], tokens_in=10, tokens_out=5, latency_s=0.5),
        ]
    )

    result = run_split(
        task,
        client,
        AgentConfig(repo_root=repo_root, traces_dir=tmp_path / "traces", run_id="split-1"),
    )

    assert result.stop_reason == "submitted"
    # Fresh conversation for each file: first call for each file has exactly 2 messages (system + user).
    assert len(client.recorded_messages[0]) == 2
    assert len(client.recorded_messages[1]) == 2
    assert len(client.recorded_messages[2]) == 2
    # No task id appears in any message.
    for msg_list in client.recorded_messages:
        assert "TASK_UNIQUE_999" not in json.dumps(msg_list)

    # Skipped files are never sent.
    all_user_text = "\n".join(m[1]["content"] for m in client.recorded_messages[:3])
    assert "package.json" in all_user_text
    assert "routes/a.js" in all_user_text
    assert "routes/b.js" in all_user_text
    for skipped in ("README.md", "notes.txt", "style.css", "logo.png", ".gitignore", ".env.example"):
        assert skipped not in all_user_text

    # Same-review duplicate preserved (2 findings from a.js); cross-review dup dropped.
    assert len(result.findings) == 2
    assert all(f.explanation != "Duplicate from LATER review (must be dropped, keep first)." for f in result.findings)
    assert result.steps == 4
    assert result.tokens == 100
    assert result.latency_s == pytest.approx(6.5)
    assert result.fabricated_count == 1
    assert result.fabrication_rate == pytest.approx(1 / 3)

    summary_path = result.trace_path / "summary.json"
    assert summary_path.is_file()
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary["unreviewed_files"] == []
    assert [f["file"] for f in summary["files"]] == ["package.json", "routes/a.js", "routes/b.js"]


def test_run_split_whole_run_token_limit_partial(tmp_path: Path) -> None:
    repo_root, task = _make_repo(tmp_path)
    client = _SplitFakeClient(
        [
            # First file consumes 150,000 tokens -> remaining 2 files stay unreviewed.
            _submit([], tokens_in=149_000, tokens_out=1_000),
        ]
    )
    result = run_split(
        task,
        client,
        AgentConfig(repo_root=repo_root, traces_dir=tmp_path / "traces", run_id="split-limit"),
    )
    assert result.stop_reason == "partial"
    assert result.tokens == 150_000
    summary = json.loads((result.trace_path / "summary.json").read_text(encoding="utf-8"))
    assert summary["unreviewed_files"] == ["routes/a.js", "routes/b.js"]


def test_run_split_propagates_api_error(tmp_path: Path) -> None:
    repo_root, task = _make_repo(tmp_path)
    client = _SplitFakeClient([DailyLimitError("quota exhausted")])
    with pytest.raises(DailyLimitError):
        run_split(
            task,
            client,
            AgentConfig(repo_root=repo_root, traces_dir=tmp_path / "traces", run_id="split-err"),
        )


def test_run_py_routes_v3_to_run_split_and_leaves_v2_unchanged(tmp_path: Path, monkeypatch) -> None:
    repo_root, _ = _make_repo(tmp_path)
    tasks_dev = repo_root / "tasks" / "dev"
    tasks_dev.mkdir(parents=True)
    (tasks_dev / "T1.yaml").write_text(
        "id: T1\nsplit: dev\ntarget: targets/app\nscope:\n  - routes/a.js\nground_truth:\n"
        "  - {id: G1, vuln_class: xss, file: routes/a.js, line_start: 1, line_end: 1}\n",
        encoding="utf-8",
    )

    called: list[str] = []

    def fake_split(task, client, cfg):
        called.append("split")
        return RunResult(stop_reason="submitted", steps=1, trace_path=tmp_path / "s")

    def fake_agent(task, client, cfg):
        called.append("agent")
        return RunResult(stop_reason="submitted", steps=2, trace_path=tmp_path / "a.jsonl")

    monkeypatch.setattr(eval_run, "run_split", fake_split)
    monkeypatch.setattr(eval_run, "run_agent", fake_agent)

    def factory(provider: str, trial: int) -> LLMClient:
        c = _SplitFakeClient([])
        c.provider = provider
        c.model = PROVIDERS[provider]["model"]
        return c

    for variant, expected in (("V3", "split"), ("V2", "agent")):
        called.clear()
        eval_run.run_eval(
            split="dev",
            models=["groq"],
            trials=1,
            variant=variant,
            task_ids=["T1"],
            out_csv=tmp_path / f"{variant}.csv",
            repo_root=repo_root,
            client_factory=factory,
            traces_dir=tmp_path / "traces",
        )
        assert called == [expected]


def test_v3_stops_at_150k_and_v3l_continues_to_300k_with_same_requests(tmp_path: Path) -> None:
    repo_root, task = _make_repo(tmp_path)
    tasks_dev = repo_root / "tasks" / "dev"
    tasks_dev.mkdir(parents=True)
    (tasks_dev / "TASK_UNIQUE_999.yaml").write_text(
        "id: TASK_UNIQUE_999\nsplit: dev\ntarget: targets/app\nscope: []\nground_truth: []\n",
        encoding="utf-8",
    )

    def make_client(provider: str, trial: int) -> LLMClient:
        c = _SplitFakeClient(
            [
                # package.json -> reaches 150,000 (V3 stops here; V3L continues)
                _submit([], tokens_in=149_000, tokens_out=1_000),
                # routes/a.js -> reaches 300,000 (V3L stops before routes/b.js)
                _submit([], tokens_in=149_000, tokens_out=1_000),
            ]
        )
        c.provider = provider
        c.model = PROVIDERS[provider]["model"]
        return c

    clients: dict[str, _SplitFakeClient] = {}

    def tracked_factory(variant_key: str):
        def factory(provider: str, trial: int) -> LLMClient:
            c = make_client(provider, trial)
            clients[variant_key] = c  # type: ignore[assignment]
            return c
        return factory

    eval_run.run_eval(
        split="dev",
        models=["groq"],
        trials=1,
        variant="V3",
        task_ids=["TASK_UNIQUE_999"],
        out_csv=tmp_path / "V3.csv",
        repo_root=repo_root,
        client_factory=tracked_factory("V3"),
        traces_dir=tmp_path / "traces_v3",
    )
    eval_run.run_eval(
        split="dev",
        models=["groq"],
        trials=1,
        variant="V3L",
        task_ids=["TASK_UNIQUE_999"],
        out_csv=tmp_path / "V3L.csv",
        repo_root=repo_root,
        client_factory=tracked_factory("V3L"),
        traces_dir=tmp_path / "traces_v3l",
    )

    v3_summary = json.loads(next((tmp_path / "traces_v3").glob("*/summary.json")).read_text(encoding="utf-8"))
    v3l_summary = json.loads(next((tmp_path / "traces_v3l").glob("*/summary.json")).read_text(encoding="utf-8"))

    # V3 stops at 150,000 tokens with 2 files unreviewed.
    assert v3_summary["stop_reason"] == "partial"
    assert v3_summary["totals"]["tokens"] == 150_000
    assert [f["file"] for f in v3_summary["files"]] == ["package.json"]
    assert v3_summary["unreviewed_files"] == ["routes/a.js", "routes/b.js"]

    # V3L continues past 150,000 and stops at 300,000 tokens with 1 file unreviewed.
    assert v3l_summary["stop_reason"] == "partial"
    assert v3l_summary["totals"]["tokens"] == 300_000
    assert [f["file"] for f in v3l_summary["files"]] == ["package.json", "routes/a.js"]
    assert v3l_summary["unreviewed_files"] == ["routes/b.js"]

    # Identical request messages for the file reviewed by both V3 and V3L.
    assert clients["V3"].recorded_messages[0] == clients["V3L"].recorded_messages[0]
