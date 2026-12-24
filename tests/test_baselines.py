"""Unit tests for evals/baselines.py (V0 raw baseline) and evals/run.py routing."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agent.llm import LLMClient, LLMResponse, PROVIDERS
from agent.loop import AgentConfig
from agent.prompts import RAW_SYSTEM_PROMPT
from agent.schema import Task, VulnClass
from evals.baselines import run_raw
import evals.run as eval_run


class _RawFakeClient(LLMClient):
    def __init__(self, responses: list[LLMResponse], cache_dir: Path | None = None) -> None:
        super().__init__(
            provider="fake",
            model="fake-model",
            api_key="fake",
            cache_dir=cache_dir,
        )
        self._responses = list(responses)
        self.calls: list[tuple[list[dict[str, Any]], list[dict[str, Any]] | None, float]] = []

    def _send(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        temperature: float,
    ) -> LLMResponse:
        self.calls.append((messages, tools, temperature))
        return self._responses.pop(0)


def _make_repo(tmp_path: Path) -> tuple[Path, Task]:
    target = tmp_path / "targets" / "app"
    target.mkdir(parents=True)
    # File > 200 lines so we verify there is no 200-line truncation.
    long_lines = [f"const x{i} = {i};" for i in range(1, 250)]
    long_lines.append("const secret = 'hardcoded-250';")
    (target / "big.js").write_text("\n".join(long_lines) + "\n", encoding="utf-8")
    (target / "small.js").write_text("const ok = true;\n", encoding="utf-8")
    (target / "package-lock.json").write_text('{"lockfileVersion": 3}\n', encoding="utf-8")
    (target / "yarn.lock").write_text("# yarn lock\n", encoding="utf-8")
    (target / "image.bin").write_bytes(b"\x89PNG\x00\x01\x02")
    task = Task(
        id="B01",
        split="dev",
        target="targets/app",
        scope=[],
    )
    return tmp_path, task


def test_raw_system_prompt_has_classes_and_no_tools() -> None:
    for vc in VulnClass:
        assert vc.value in RAW_SYSTEM_PROMPT
    assert "read_file" not in RAW_SYSTEM_PROMPT
    assert "submit_findings" not in RAW_SYSTEM_PROMPT
    assert "tool" not in RAW_SYSTEM_PROMPT.lower()


def test_run_raw_single_call_full_files_skips_locks_and_binary(tmp_path: Path) -> None:
    repo_root, task = _make_repo(tmp_path)
    good = {
        "vuln_class": "hardcoded_secret",
        "file": "big.js",
        "line_start": 250,
        "line_end": 250,
        "evidence": "const secret = 'hardcoded-250';",
        "severity": "high",
        "explanation": "Hardcoded secret on line 250.",
    }
    invented = {
        "vuln_class": "sql_injection",
        "file": "big.js",
        "line_start": 10,
        "line_end": 10,
        "evidence": "db.query(req.query.id)",
        "severity": "critical",
        "explanation": "Invented line.",
    }

    client = _RawFakeClient(
        [
            LLMResponse(
                text=json.dumps([good, invented]),
                input_tokens=300,
                output_tokens=50,
            )
        ]
    )
    cfg = AgentConfig(
        max_tokens_total=10,  # Token budget must NOT apply to V0.
        repo_root=repo_root,
        traces_dir=tmp_path / "traces",
        run_id="raw-test",
    )
    result = run_raw(task, client, cfg)

    assert len(client.calls) == 1
    messages, tools, temperature = client.calls[0]
    assert tools is None
    assert temperature == 0.0
    user_prompt = messages[1]["content"]
    assert "=== big.js ===" in user_prompt
    assert "=== small.js ===" in user_prompt
    assert "250| const secret = 'hardcoded-250';" in user_prompt
    assert "1| const ok = true;" in user_prompt
    assert "package-lock.json" not in user_prompt
    assert "yarn.lock" not in user_prompt
    assert "image.bin" not in user_prompt

    # Invented quote is kept, but counted as fabricated (1/2 = 0.5).
    assert result.stop_reason == "submitted"
    assert result.steps == 1
    assert result.tokens == 350
    assert len(result.findings) == 2
    assert result.fabricated_count == 1
    assert result.fabrication_rate == pytest.approx(0.5)
    assert result.trace_path.is_file()


def test_run_raw_matches_sandbox_list_files(tmp_path: Path) -> None:
    from agent.tools import Sandbox, list_files

    repo_root, task = _make_repo(tmp_path)
    target = repo_root / "targets" / "app"
    (target / ".env").write_text("SECRET=1\n", encoding="utf-8")
    (target / ".env.example").write_text("SECRET=placeholder\n", encoding="utf-8")
    (target / "data.db").write_text("sqlite data\n", encoding="utf-8")
    nm = target / "node_modules" / "pkg"
    nm.mkdir(parents=True)
    (nm / "index.js").write_text("module.exports = 1;\n", encoding="utf-8")

    expected_files = list_files(Sandbox(target, scope=task.scope))
    assert ".env" not in expected_files
    assert "data.db" not in expected_files
    assert ".env.example" in expected_files

    client = _RawFakeClient([LLMResponse(text="[]", input_tokens=20, output_tokens=2)])
    run_raw(task, client, AgentConfig(repo_root=repo_root, traces_dir=tmp_path / "traces", run_id="raw-match"))
    user_prompt = client.calls[0][0][1]["content"]
    import re
    bundled_files = re.findall(r"^=== (.+) ===$", user_prompt, flags=re.MULTILINE)
    assert bundled_files == expected_files


def test_run_raw_bad_json(tmp_path: Path) -> None:
    repo_root, task = _make_repo(tmp_path)
    client = _RawFakeClient([LLMResponse(text="not valid json at all", input_tokens=50, output_tokens=5)])
    result = run_raw(
        task,
        client,
        AgentConfig(repo_root=repo_root, traces_dir=tmp_path / "traces", run_id="raw-bad"),
    )
    assert result.stop_reason == "bad_json"
    assert result.steps == 1
    assert result.findings == []
    assert result.fabricated_count == 0
    assert result.fabrication_rate == 0.0


def test_run_py_routes_only_v0_to_run_raw(tmp_path: Path, monkeypatch) -> None:
    repo_root, _ = _make_repo(tmp_path)
    tasks_dev = repo_root / "tasks" / "dev"
    tasks_dev.mkdir(parents=True)
    (tasks_dev / "B01.yaml").write_text(
        "id: B01\nsplit: dev\ntarget: targets/app\nscope:\n  - small.js\nground_truth: []\n",
        encoding="utf-8",
    )

    called: list[str] = []

    def fake_run_raw(task, client, cfg):
        called.append("raw")
        from agent.loop import RunResult
        return RunResult(stop_reason="submitted", steps=1, trace_path=tmp_path / "t.jsonl")

    def fake_run_agent(task, client, cfg):
        called.append("agent")
        from agent.loop import RunResult
        return RunResult(stop_reason="submitted", steps=2, trace_path=tmp_path / "t.jsonl")

    monkeypatch.setattr(eval_run, "run_raw", fake_run_raw)
    monkeypatch.setattr(eval_run, "run_agent", fake_run_agent)

    def factory(provider: str, trial: int) -> LLMClient:
        c = _RawFakeClient([])
        c.provider = provider
        c.model = PROVIDERS[provider]["model"]
        return c

    for variant, expected in (("V0", "raw"), ("V1", "agent"), ("V2", "agent")):
        called.clear()
        eval_run.run_eval(
            split="dev",
            models=["groq"],
            trials=1,
            variant=variant,
            task_ids=["B01"],
            out_csv=tmp_path / f"{variant}.csv",
            repo_root=repo_root,
            client_factory=factory,
            traces_dir=tmp_path / "traces",
        )
        assert called == [expected]
