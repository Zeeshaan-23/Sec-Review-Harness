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
)
from agent.llm import LLMClient, LLMResponse, PROVIDERS
from agent.loop import AgentConfig, RunResult
from agent.schema import Severity, Task, VulnClass
from agent.tools import Sandbox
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
