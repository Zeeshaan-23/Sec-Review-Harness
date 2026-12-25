"""Unit tests for evals/baselines.py (V0 raw baseline) and evals/run.py routing."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agent.llm import LLMClient, LLMResponse, PROVIDERS
from agent.loop import AgentConfig
from agent.prompts import FILE_SYSTEM_PROMPT, RAW_SYSTEM_PROMPT
from agent.schema import Task, VulnClass
from agent.split import run_split
from evals.baselines import run_raw, run_raw_split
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
        "id: B01\nsplit: dev\ntarget: targets/app\nscope:\n  - small.js\nground_truth:\n"
        "  - {id: G1, vuln_class: xss, file: small.js, line_start: 1, line_end: 1}\n",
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


def _make_split_repo(tmp_path: Path) -> tuple[Path, Task]:
    target = tmp_path / "targets" / "app"
    (target / "routes").mkdir(parents=True)
    (target / "public").mkdir(parents=True)
    (target / "routes" / "a.js").write_text("const secret = 'aaa';\nconst k = 'bbb';\n", encoding="utf-8")
    (target / "routes" / "b.js").write_text("const other = 'ccc';\n", encoding="utf-8")
    (target / "package.json").write_text('{"name": "app"}\n', encoding="utf-8")
    (target / "README.md").write_text("# readme\n", encoding="utf-8")
    (target / "notes.txt").write_text("notes\n", encoding="utf-8")
    (target / "public" / "style.css").write_text("body{}\n", encoding="utf-8")
    (target / "public" / "logo.png").write_bytes(b"\x89PNG\x00\x01")
    (target / ".gitignore").write_text("node_modules/\n", encoding="utf-8")
    (target / ".env.example").write_text("KEY=example\n", encoding="utf-8")
    task = Task(
        id="VS01",
        split="dev",
        target="targets/app",
        scope=[],
    )
    return tmp_path, task


def _submit_tool(findings: list[dict[str, Any]]) -> LLMResponse:
    return LLMResponse(
        text="submit",
        tool_calls=[{"id": "s1", "name": "submit_findings", "args": {"findings": findings}}],
        input_tokens=10,
        output_tokens=5,
        latency_s=0.1,
    )


def test_run_raw_split_one_call_per_file_no_tools_and_matches_v3(tmp_path: Path) -> None:
    repo_root, task = _make_split_repo(tmp_path)

    v3_client = _RawFakeClient([_submit_tool([]), _submit_tool([]), _submit_tool([])])
    run_split(
        task,
        v3_client,
        AgentConfig(repo_root=repo_root, traces_dir=tmp_path / "traces", run_id="v3-ref"),
    )

    class _PreservingLatencyClient(_RawFakeClient):
        def chat(
            self,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]] | None = None,
            temperature: float = 0.0,
        ) -> LLMResponse:
            self.calls.append((messages, tools, temperature))
            return self._responses.pop(0)

    v0s_client = _PreservingLatencyClient(
        [
            LLMResponse(text="[]", input_tokens=10, output_tokens=5, latency_s=1.0, cost_usd=0.01),
            LLMResponse(text="[]", input_tokens=20, output_tokens=10, latency_s=2.0, cost_usd=0.02),
            LLMResponse(text="[]", input_tokens=30, output_tokens=15, latency_s=3.0, cost_usd=0.03),
        ]
    )
    result = run_raw_split(
        task,
        v0s_client,
        AgentConfig(repo_root=repo_root, traces_dir=tmp_path / "traces", run_id="v0s-ref"),
    )

    # One call per reviewable file, no tools, temperature 0.
    assert len(v0s_client.calls) == 3
    assert len(v3_client.calls) == 3
    for (v0s_msgs, v0s_tools, v0s_temp), (v3_msgs, _v3_tools, _v3_temp) in zip(
        v0s_client.calls, v3_client.calls
    ):
        assert v0s_tools is None
        assert v0s_temp == 0.0
        assert v0s_msgs[0] == {"role": "system", "content": RAW_SYSTEM_PROMPT}
        # Exact same user message (file path + numbered content) as V3.
        assert v0s_msgs[1] == v3_msgs[1]
        # V3 system prompt and request format are unchanged.
        assert v3_msgs[0] == {"role": "system", "content": FILE_SYSTEM_PROMPT}
        assert "VS01" not in json.dumps(v3_msgs)

    # Exact same file list and order in summary.json as V3.
    v3_summary = json.loads((tmp_path / "traces" / "v3-ref" / "summary.json").read_text(encoding="utf-8"))
    v0s_summary = json.loads((result.trace_path / "summary.json").read_text(encoding="utf-8"))
    assert [f["file"] for f in v0s_summary["files"]] == [f["file"] for f in v3_summary["files"]]
    assert [f["file"] for f in v0s_summary["files"]] == ["package.json", "routes/a.js", "routes/b.js"]

    # Trace file saved per reviewable file.
    for stem in ("package.json", "routes__a.js", "routes__b.js"):
        assert (result.trace_path / f"{stem}.jsonl").is_file()

    assert result.stop_reason == "submitted"
    assert result.steps == 3
    assert result.tokens == 90
    assert result.latency_s == pytest.approx(6.0)
    assert result.cost == pytest.approx(0.06)
    assert result.findings == []
    assert result.fabricated_count == 0
    assert result.fabrication_rate == 0.0


def test_run_raw_split_merge_rule_and_fabrication_kept(tmp_path: Path) -> None:
    repo_root, task = _make_split_repo(tmp_path)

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
        "explanation": "Same-review overlap (must be kept).",
    }
    f_a1_cross_review_dup = {
        "vuln_class": "hardcoded_secret",
        "file": "routes/a.js",
        "line_start": 1,
        "line_end": 1,
        "evidence": "const secret = 'aaa';",
        "severity": "high",
        "explanation": "Cross-review dup (must be dropped).",
    }
    f_fabricated = {
        "vuln_class": "sql_injection",
        "file": "routes/b.js",
        "line_start": 1,
        "line_end": 1,
        "evidence": "db.query(invented)",
        "severity": "high",
        "explanation": "Invented quote.",
    }

    client = _RawFakeClient(
        [
            LLMResponse(text="[]", input_tokens=10, output_tokens=5),
            LLMResponse(text=json.dumps([f_a1, f_a1_same_review_dup]), input_tokens=20, output_tokens=10),
            LLMResponse(text=json.dumps([f_a1_cross_review_dup, f_fabricated]), input_tokens=30, output_tokens=10),
        ]
    )
    result = run_raw_split(
        task,
        client,
        AgentConfig(repo_root=repo_root, traces_dir=tmp_path / "traces", run_id="v0s-merge"),
    )

    assert result.stop_reason == "submitted"
    # Kept: f_a1, f_a1_same_review_dup, f_fabricated. Dropped: f_a1_cross_review_dup.
    assert len(result.findings) == 3
    explanations = [f.explanation for f in result.findings]
    assert "First secret." in explanations
    assert "Same-review overlap (must be kept)." in explanations
    assert "Invented quote." in explanations
    assert "Cross-review dup (must be dropped)." not in explanations
    assert result.fabricated_count == 1
    assert result.fabrication_rate == pytest.approx(1 / 3)


def test_run_raw_split_bad_json_partial_keeps_other_findings(tmp_path: Path) -> None:
    repo_root, task = _make_split_repo(tmp_path)

    f_a = {
        "vuln_class": "hardcoded_secret",
        "file": "routes/a.js",
        "line_start": 1,
        "line_end": 1,
        "evidence": "const secret = 'aaa';",
        "severity": "high",
        "explanation": "Real secret in a.js.",
    }
    f_b = {
        "vuln_class": "hardcoded_secret",
        "file": "routes/b.js",
        "line_start": 1,
        "line_end": 1,
        "evidence": "const other = 'ccc';",
        "severity": "high",
        "explanation": "Real secret in b.js.",
    }

    client = _RawFakeClient(
        [
            LLMResponse(text="not valid json", input_tokens=10, output_tokens=5, latency_s=1.0),
            LLMResponse(text=json.dumps([f_a]), input_tokens=20, output_tokens=5, latency_s=1.0),
            LLMResponse(text=json.dumps([f_b]), input_tokens=20, output_tokens=5, latency_s=1.0),
        ]
    )
    result = run_raw_split(
        task,
        client,
        AgentConfig(repo_root=repo_root, traces_dir=tmp_path / "traces", run_id="v0s-bad"),
    )

    assert result.stop_reason == "partial"
    assert result.steps == 3
    assert len(result.findings) == 2
    assert [f.file for f in result.findings] == ["routes/a.js", "routes/b.js"]
    summary = json.loads((result.trace_path / "summary.json").read_text(encoding="utf-8"))
    assert summary["stop_reason"] == "partial"
    assert [f["stop_reason"] for f in summary["files"]] == ["bad_json", "submitted", "submitted"]


def test_run_py_routes_v0s_to_run_raw_split(tmp_path: Path, monkeypatch) -> None:
    repo_root, _ = _make_split_repo(tmp_path)
    tasks_dev = repo_root / "tasks" / "dev"
    tasks_dev.mkdir(parents=True)
    (tasks_dev / "VS01.yaml").write_text(
        "id: VS01\nsplit: dev\ntarget: targets/app\nscope:\n  - routes/a.js\nground_truth: []\n",
        encoding="utf-8",
    )

    called: list[str] = []

    def fake_raw_split(task, client, cfg):
        called.append("raw_split")
        from agent.loop import RunResult
        return RunResult(stop_reason="submitted", steps=1, trace_path=tmp_path / "t")

    monkeypatch.setattr(eval_run, "run_raw_split", fake_raw_split)

    def factory(provider: str, trial: int) -> LLMClient:
        c = _RawFakeClient([])
        c.provider = provider
        c.model = PROVIDERS[provider]["model"]
        return c

    eval_run.run_eval(
        split="dev",
        models=["groq"],
        trials=1,
        variant="V0S",
        task_ids=["VS01"],
        out_csv=tmp_path / "V0S.csv",
        repo_root=repo_root,
        client_factory=factory,
        traces_dir=tmp_path / "traces",
    )
    assert called == ["raw_split"]
