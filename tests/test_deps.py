"""Unit tests for agent/deps.py (variant V4A) and evals/run.py routing."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from agent.deps import (
    OSVLookupError,
    OSV_QUERY_URL,
    check_scoped_dependencies,
    run_v4a,
    run_v4b,
)
from agent.llm import LLMClient, LLMResponse, PROVIDERS
from agent.loop import AgentConfig, RunResult
from agent.prompts import CHECKLIST_SYSTEM_PROMPT
from agent.schema import Severity, Task, VulnClass
from agent.tools import Sandbox
from evals.baselines import run_raw_split
import evals.run as eval_run


class _FakeLLMClient(LLMClient):
    def __init__(self, responses: list[LLMResponse]) -> None:
        super().__init__(provider="fake", model="fake-model", api_key="fake", max_retries=1)
        self._responses = list(responses)
        self.calls: list[tuple[list[dict[str, Any]], list[dict[str, Any]] | None, float]] = []

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.0,
    ) -> LLMResponse:
        self.calls.append((messages, tools, temperature))
        return self._responses.pop(0)

    def _send(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        temperature: float,
    ) -> LLMResponse:
        raise AssertionError("chat() is overridden")


def _make_app(tmp_path: Path) -> tuple[Path, Task, Sandbox]:
    target = tmp_path / "targets" / "app"
    target.mkdir(parents=True)
    (target / "package.json").write_text(
        json.dumps(
            {
                "name": "demo",
                "dependencies": {
                    "lodash": "4.17.15",
                    "safe-pkg": "1.0.0",
                    "express": "^4.0.0",
                },
                "devDependencies": {
                    "lodash": "4.17.15",
                    "no-sev": "0.1.0",
                },
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (target / "requirements.txt").write_text(
        "# comment\n"
        "requests==2.19.1\n"
        "flask>=2.0.0\n",
        encoding="utf-8",
    )
    (target / "app.js").write_text("const secret = 'hardcoded';\n", encoding="utf-8")
    task = Task(id="D4A", split="dev", target="targets/app", scope=[])
    sandbox = Sandbox(target, scope=[])
    return tmp_path, task, sandbox


def _mock_osv_client(
    responses: dict[tuple[str, str, str, str | None], tuple[int, dict[str, Any]]],
    recorded: list[dict[str, Any]] | None = None,
) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == OSV_QUERY_URL
        assert request.method == "POST"
        body = json.loads(request.content.decode("utf-8"))
        if recorded is not None:
            recorded.append(body)
        # Only allowed fields sent to OSV.
        assert set(body.keys()).issubset({"version", "package", "page_token"})
        assert set(body["package"].keys()) == {"name", "ecosystem"}
        key = (
            body["package"]["ecosystem"],
            body["package"]["name"],
            body["version"],
            body.get("page_token"),
        )
        status, payload = responses.get(key, (200, {}))
        return httpx.Response(status, json=payload)

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_vulnerable_clean_pagination_withdrawn_range_and_dedup(tmp_path: Path) -> None:
    _repo_root, _task, sandbox = _make_app(tmp_path)
    snapshot_path = tmp_path / "data" / "osv_snapshot.json"
    recorded: list[dict[str, Any]] = []

    osv = _mock_osv_client(
        {
            ("npm", "lodash", "4.17.15", None): (
                200,
                {
                    "vulns": [
                        {
                            "id": "GHSA-PAGE-1",
                            "database_specific": {"severity": "MODERATE"},
                        },
                        {
                            "id": "GHSA-WITHDRAWN",
                            "withdrawn": "2024-01-01T00:00:00Z",
                            "database_specific": {"severity": "CRITICAL"},
                        },
                    ],
                    "next_page_token": "tok-2",
                },
            ),
            ("npm", "lodash", "4.17.15", "tok-2"): (
                200,
                {
                    "vulns": [
                        {
                            "id": "GHSA-PAGE-2",
                            "database_specific": {"severity": "HIGH"},
                        }
                    ]
                },
            ),
            ("npm", "safe-pkg", "1.0.0", None): (200, {}),
            ("npm", "no-sev", "0.1.0", None): (
                200,
                {"vulns": [{"id": "GHSA-NO-SEV"}]},
            ),
            ("PyPI", "requests", "2.19.1", None): (
                200,
                {
                    "vulns": [
                        {
                            "id": "PYSEC-2018-28",
                            "database_specific": {"severity": "CRITICAL"},
                        }
                    ]
                },
            ),
        },
        recorded=recorded,
    )

    res = check_scoped_dependencies(sandbox, snapshot_path=snapshot_path, http_client=osv)

    # One finding per unique vulnerable package (lodash appears twice in package.json -> only 1 finding).
    assert len(res.findings) == 3
    by_pkg = {f.explanation.split("package ")[1].split("==")[0]: f for f in res.findings}
    assert set(by_pkg) == {"lodash", "no-sev", "requests"}

    # Highest non-withdrawn severity wins (withdrawn CRITICAL ignored -> HIGH).
    lodash_f = by_pkg["lodash"]
    assert lodash_f.vuln_class == VulnClass.VULNERABLE_DEPENDENCY
    assert lodash_f.severity == Severity.HIGH
    assert "GHSA-PAGE-1" in lodash_f.explanation
    assert "GHSA-PAGE-2" in lodash_f.explanation
    assert "GHSA-WITHDRAWN" not in lodash_f.explanation
    assert lodash_f.file == "package.json"
    assert lodash_f.line_start == lodash_f.line_end
    assert '"lodash": "4.17.15"' in lodash_f.evidence

    # Missing severity defaults to medium.
    assert by_pkg["no-sev"].severity == Severity.MEDIUM

    # PyPI finding uses exact line and critical severity.
    req_f = by_pkg["requests"]
    assert req_f.file == "requirements.txt"
    assert req_f.line_start == 2
    assert req_f.line_end == 2
    assert req_f.evidence == "requests==2.19.1"
    assert req_f.severity == Severity.CRITICAL
    assert "PYSEC-2018-28" in req_f.explanation

    # Skipped ranges listed as "not checked".
    not_checked_pkgs = {(r["package"], r["spec"], r["status"]) for r in res.not_checked}
    assert ("express", "^4.0.0", "not checked") in not_checked_pkgs
    assert ("flask", ">=2.0.0", "not checked") in not_checked_pkgs

    # Snapshot saved with fetched_at date and reused on second run with zero HTTP calls.
    snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
    assert "npm:lodash@4.17.15" in snapshot
    assert "fetched_at" in snapshot["npm:lodash@4.17.15"]

    calls_before = len(recorded)
    assert calls_before == 5  # lodash (2 pages), safe-pkg, no-sev, requests
    res2 = check_scoped_dependencies(sandbox, snapshot_path=snapshot_path, http_client=osv)
    assert len(recorded) == calls_before  # zero new HTTP calls!
    assert len(res2.findings) == 3


def test_failed_lookup_raises_error(tmp_path: Path) -> None:
    _repo_root, _task, sandbox = _make_app(tmp_path)
    snapshot_path = tmp_path / "data" / "osv_snapshot.json"
    osv = _mock_osv_client(
        {
            ("npm", "lodash", "4.17.15", None): (500, {"error": "server error"}),
        }
    )
    with pytest.raises(OSVLookupError, match="HTTP 500"):
        check_scoped_dependencies(sandbox, snapshot_path=snapshot_path, http_client=osv)
    assert not snapshot_path.exists()


def test_run_v4a_drops_clean_model_finding_keeps_other_findings_and_dedups(tmp_path: Path) -> None:
    repo_root, task, _sandbox = _make_app(tmp_path)
    snapshot_path = tmp_path / "data" / "osv_snapshot.json"
    # Reviewable sorted order: app.js, package.json, requirements.txt
    pkg_lines = (repo_root / "targets" / "app" / "package.json").read_text(encoding="utf-8").splitlines()
    safe_line = next(i for i, l in enumerate(pkg_lines, start=1) if '"safe-pkg"' in l)
    lodash_line = next(i for i, l in enumerate(pkg_lines, start=1) if '"lodash"' in l)

    model_secret = {
        "vuln_class": "hardcoded_secret",
        "file": "app.js",
        "line_start": 1,
        "line_end": 1,
        "evidence": "const secret = 'hardcoded';",
        "severity": "high",
        "explanation": "Hardcoded secret.",
    }
    model_clean_dep = {
        "vuln_class": "vulnerable_dependency",
        "file": "package.json",
        "line_start": safe_line,
        "line_end": safe_line,
        "evidence": '"safe-pkg": "1.0.0"',
        "severity": "high",
        "explanation": "Model falsely flagged safe-pkg.",
    }
    model_dup_lodash = {
        "vuln_class": "vulnerable_dependency",
        "file": "package.json",
        "line_start": lodash_line,
        "line_end": lodash_line,
        "evidence": '"lodash": "4.17.15"',
        "severity": "low",
        "explanation": "Model also flagged lodash.",
    }

    llm = _FakeLLMClient(
        [
            LLMResponse(text=json.dumps([model_secret]), input_tokens=10, output_tokens=5),
            LLMResponse(text=json.dumps([model_clean_dep, model_dup_lodash]), input_tokens=20, output_tokens=10),
            LLMResponse(text="[]", input_tokens=10, output_tokens=5),
        ]
    )
    osv = _mock_osv_client(
        {
            ("npm", "lodash", "4.17.15", None): (
                200,
                {"vulns": [{"id": "GHSA-LODASH", "database_specific": {"severity": "HIGH"}}]},
            ),
            ("npm", "safe-pkg", "1.0.0", None): (200, {}),
            ("npm", "no-sev", "0.1.0", None): (200, {}),
            ("PyPI", "requests", "2.19.1", None): (200, {}),
        }
    )

    result = run_v4a(
        task,
        llm,
        AgentConfig(repo_root=repo_root, traces_dir=tmp_path / "traces", run_id="v4a-test"),
        snapshot_path=snapshot_path,
        http_client=osv,
    )

    # Kept: hardcoded_secret from model + 1 OSV lodash finding.
    # Dropped: safe-pkg (osv_clean) and model's duplicate lodash (duplicate_of_osv).
    assert result.stop_reason == "submitted"
    assert len(result.findings) == 2
    assert {f.vuln_class for f in result.findings} == {
        VulnClass.HARDCODED_SECRET,
        VulnClass.VULNERABLE_DEPENDENCY,
    }
    assert result.fabricated_count == 0

    deps_trace = json.loads((result.trace_path / "deps_check.json").read_text(encoding="utf-8"))
    dropped_reasons = [d["reason"] for d in deps_trace["dropped_model_findings"]]
    assert sorted(dropped_reasons) == ["duplicate_of_osv", "osv_clean"]
    assert any(r["package"] == "express" and r["status"] == "not checked" for r in deps_trace["not_checked"])


def test_run_py_routes_v4a(tmp_path: Path, monkeypatch) -> None:
    repo_root, _task, _sandbox = _make_app(tmp_path)
    tasks_dev = repo_root / "tasks" / "dev"
    tasks_dev.mkdir(parents=True)
    (tasks_dev / "D4A.yaml").write_text(
        "id: D4A\nsplit: dev\ntarget: targets/app\nscope: []\nground_truth: []\n",
        encoding="utf-8",
    )

    called: list[str] = []

    def fake_v4a(task, client, cfg):
        called.append("v4a")
        return RunResult(stop_reason="submitted", steps=1, trace_path=tmp_path / "t")

    monkeypatch.setattr(eval_run, "run_v4a", fake_v4a)

    def factory(provider: str, trial: int) -> LLMClient:
        c = _FakeLLMClient([])
        c.provider = provider
        c.model = PROVIDERS[provider]["model"]
        return c

    eval_run.run_eval(
        split="dev",
        models=["groq"],
        trials=1,
        variant="V4A",
        task_ids=["D4A"],
        out_csv=tmp_path / "V4A.csv",
        repo_root=repo_root,
        client_factory=factory,
        traces_dir=tmp_path / "traces",
    )
    assert called == ["v4a"]


def test_run_v4b_pass1_matches_v0s_merges_dedups_and_totals(tmp_path: Path) -> None:
    repo_root, task, _sandbox = _make_app(tmp_path)
    (repo_root / "targets" / "app" / "app.js").write_text(
        "const secret = 'hardcoded';\n"
        "eval(req.query.code);\n",
        encoding="utf-8",
    )
    snapshot_path = tmp_path / "data" / "osv_snapshot.json"
    # Reviewable sorted order: app.js, package.json, requirements.txt
    v0s_client = _FakeLLMClient(
        [
            LLMResponse(text="[]", input_tokens=1, output_tokens=1),
            LLMResponse(text="[]", input_tokens=1, output_tokens=1),
            LLMResponse(text="[]", input_tokens=1, output_tokens=1),
        ]
    )
    run_raw_split(
        task,
        v0s_client,
        AgentConfig(repo_root=repo_root, traces_dir=tmp_path / "traces", run_id="v0s-ref"),
    )

    p1_secret = {
        "vuln_class": "hardcoded_secret",
        "file": "app.js",
        "line_start": 1,
        "line_end": 1,
        "evidence": "const secret = 'hardcoded';",
        "severity": "high",
        "explanation": "Pass 1 secret.",
    }
    p2_dup_secret = {
        "vuln_class": "hardcoded_secret",
        "file": "app.js",
        "line_start": 1,
        "line_end": 1,
        "evidence": "const secret = 'hardcoded';",
        "severity": "critical",
        "explanation": "Pass 2 duplicate secret (should drop).",
    }
    p2_new_eval = {
        "vuln_class": "code_injection",
        "file": "app.js",
        "line_start": 2,
        "line_end": 2,
        "evidence": "eval(req.query.code);",
        "severity": "critical",
        "explanation": "Pass 2 new code injection.",
    }

    v4b_client = _FakeLLMClient(
        [
            # Pass 1: app.js, package.json, requirements.txt
            LLMResponse(text=json.dumps([p1_secret]), input_tokens=10, output_tokens=5, latency_s=1.0, cost_usd=0.01),
            LLMResponse(text="[]", input_tokens=12, output_tokens=3, latency_s=1.1, cost_usd=0.01),
            LLMResponse(text="[]", input_tokens=8, output_tokens=2, latency_s=0.9, cost_usd=0.01),
            # Pass 2: app.js, package.json, requirements.txt
            LLMResponse(
                text=f"notes here\n```json\n{json.dumps([p2_dup_secret, p2_new_eval])}\n```",
                input_tokens=20,
                output_tokens=10,
                latency_s=2.0,
                cost_usd=0.02,
            ),
            LLMResponse(text="notes\n```json\n[]\n```", input_tokens=15, output_tokens=5, latency_s=1.5, cost_usd=0.02),
            LLMResponse(text="notes\n```json\n[]\n```", input_tokens=14, output_tokens=6, latency_s=1.5, cost_usd=0.02),
        ]
    )
    osv = _mock_osv_client(
        {
            ("npm", "lodash", "4.17.15", None): (
                200,
                {"vulns": [{"id": "GHSA-LODASH", "database_specific": {"severity": "HIGH"}}]},
            ),
            ("npm", "safe-pkg", "1.0.0", None): (200, {}),
            ("npm", "no-sev", "0.1.0", None): (200, {}),
            ("PyPI", "requests", "2.19.1", None): (200, {}),
        }
    )

    result = run_v4b(
        task,
        v4b_client,
        AgentConfig(repo_root=repo_root, traces_dir=tmp_path / "traces", run_id="v4b-test"),
        snapshot_path=snapshot_path,
        http_client=osv,
    )

    # Pass 1 requests are identical to V0S.
    assert len(v4b_client.calls) == 6
    assert v4b_client.calls[:3] == v0s_client.calls

    # Pass 2 uses CHECKLIST_SYSTEM_PROMPT, same user message, no tools, and does not mention pass 1 findings.
    for (p1_msgs, _p1_tools, _p1_temp), (p2_msgs, p2_tools, p2_temp) in zip(
        v4b_client.calls[:3], v4b_client.calls[3:]
    ):
        assert p2_tools is None
        assert p2_temp == 0.0
        assert p2_msgs[0] == {"role": "system", "content": CHECKLIST_SYSTEM_PROMPT}
        assert p2_msgs[1] == p1_msgs[1]
        assert "Pass 1 secret." not in json.dumps(p2_msgs)

    # Final findings: pass 1 secret (pass 2 dup dropped) + pass 2 eval + OSV lodash.
    assert result.stop_reason == "submitted"
    assert len(result.findings) == 3
    explanations = [f.explanation for f in result.findings]
    assert "Pass 1 secret." in explanations
    assert "Pass 2 new code injection." in explanations
    assert "Pass 2 duplicate secret (should drop)." not in explanations

    # Totals include both passes.
    assert result.steps == 6
    assert result.tokens == (10 + 5 + 12 + 3 + 8 + 2) + (20 + 10 + 15 + 5 + 14 + 6)
    assert result.latency_s == pytest.approx(8.0)
    assert result.cost == pytest.approx(0.09)

    # Pass 2 replies saved in trace and finding sources recorded.
    assert (result.trace_path / "pass2" / "app.js.jsonl").is_file()
    assert (result.trace_path / "pass2" / "summary.json").is_file()
    sources = json.loads((result.trace_path / "finding_sources.json").read_text(encoding="utf-8"))
    assert [s["source"] for s in sources] == ["pass1", "pass2", "osv"]
    assert sources[0]["finding"]["explanation"] == "Pass 1 secret."
    assert sources[1]["finding"]["explanation"] == "Pass 2 new code injection."
    assert sources[2]["finding"]["vuln_class"] == "vulnerable_dependency"


def test_run_v4b_pass2_bad_json_keeps_pass1_and_marks_partial(tmp_path: Path) -> None:
    repo_root, task, _sandbox = _make_app(tmp_path)
    snapshot_path = tmp_path / "data" / "osv_snapshot.json"

    p1_secret = {
        "vuln_class": "hardcoded_secret",
        "file": "app.js",
        "line_start": 1,
        "line_end": 1,
        "evidence": "const secret = 'hardcoded';",
        "severity": "high",
        "explanation": "Pass 1 secret.",
    }

    v4b_client = _FakeLLMClient(
        [
            # Pass 1: app.js, package.json, requirements.txt
            LLMResponse(text=json.dumps([p1_secret]), input_tokens=10, output_tokens=5, latency_s=1.0, cost_usd=0.01),
            LLMResponse(text="[]", input_tokens=10, output_tokens=5, latency_s=1.0, cost_usd=0.01),
            LLMResponse(text="[]", input_tokens=10, output_tokens=5, latency_s=1.0, cost_usd=0.01),
            # Pass 2: bad JSON on app.js, valid on the others
            LLMResponse(text="not valid json at all", input_tokens=20, output_tokens=5, latency_s=2.0, cost_usd=0.02),
            LLMResponse(text="```json\n[]\n```", input_tokens=10, output_tokens=5, latency_s=1.0, cost_usd=0.01),
            LLMResponse(text="```json\n[]\n```", input_tokens=10, output_tokens=5, latency_s=1.0, cost_usd=0.01),
        ]
    )
    osv = _mock_osv_client(
        {
            ("npm", "lodash", "4.17.15", None): (200, {}),
            ("npm", "safe-pkg", "1.0.0", None): (200, {}),
            ("npm", "no-sev", "0.1.0", None): (200, {}),
            ("PyPI", "requests", "2.19.1", None): (200, {}),
        }
    )

    result = run_v4b(
        task,
        v4b_client,
        AgentConfig(repo_root=repo_root, traces_dir=tmp_path / "traces", run_id="v4b-bad"),
        snapshot_path=snapshot_path,
        http_client=osv,
    )

    assert result.stop_reason == "partial"
    assert len(result.findings) == 1
    assert result.findings[0].explanation == "Pass 1 secret."
    assert result.steps == 6
    assert result.tokens == 100
    assert result.latency_s == pytest.approx(7.0)
    assert result.cost == pytest.approx(0.07)

    pass2_summary = json.loads((result.trace_path / "pass2" / "summary.json").read_text(encoding="utf-8"))
    assert pass2_summary["stop_reason"] == "partial"
    assert pass2_summary["files"][0]["stop_reason"] == "bad_json"


def test_run_py_routes_v4b(tmp_path: Path, monkeypatch) -> None:
    repo_root, _task, _sandbox = _make_app(tmp_path)
    tasks_dev = repo_root / "tasks" / "dev"
    tasks_dev.mkdir(parents=True)
    (tasks_dev / "D4B.yaml").write_text(
        "id: D4B\nsplit: dev\ntarget: targets/app\nscope: []\nground_truth: []\n",
        encoding="utf-8",
    )

    called: list[str] = []

    def fake_v4b(task, client, cfg):
        called.append("v4b")
        return RunResult(stop_reason="submitted", steps=2, trace_path=tmp_path / "t")

    monkeypatch.setattr(eval_run, "run_v4b", fake_v4b)

    def factory(provider: str, trial: int) -> LLMClient:
        c = _FakeLLMClient([])
        c.provider = provider
        c.model = PROVIDERS[provider]["model"]
        return c

    eval_run.run_eval(
        split="dev",
        models=["groq"],
        trials=1,
        variant="V4B",
        task_ids=["D4B"],
        out_csv=tmp_path / "V4B.csv",
        repo_root=repo_root,
        client_factory=factory,
        traces_dir=tmp_path / "traces",
    )
    assert called == ["v4b"]
