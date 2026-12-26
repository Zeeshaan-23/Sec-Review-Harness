"""Offline unit tests for agent/check.py, variant V4C in agent/deps.py, and evals/run.py routing."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from agent.check import CHECKER_MAX_TOKENS_TOTAL, check_finding
from agent.deps import OSV_QUERY_URL, run_v4b, run_v4c, run_v4d
from agent.llm import DailyLimitError, LLMClient, LLMResponse, PROVIDERS
from agent.loop import AgentConfig, RunResult
from agent.prompts import CHECKER_SYSTEM_PROMPT, SECOND_OPINION_SYSTEM_PROMPT
from agent.schema import Finding, Severity, Task, VulnClass
from agent.tools import Sandbox
import evals.run as eval_run


EXPECTED_CHECKER_PROMPT = """You are checking one security finding that another reviewer reported. It may be right or wrong.
Try to disprove it. The protection may be in another file, so use the tools to look for it.
Finish by calling submit_verdict with one of these verdicts:
- "false": you found code that proves the finding is wrong. Copy that code exactly as evidence, with its file and line numbers.
- "real": you looked and the finding holds.
- "unsure": anything else.
Never answer "false" because you suspect a protection exists. You must have seen it.
"""


class _FakeLLMClient(LLMClient):
    def __init__(self, responses: list[LLMResponse | Exception]) -> None:
        super().__init__(provider="fake", model="fake-model", api_key="fake", max_retries=1)
        self._responses = list(responses)
        self.calls: list[tuple[list[dict[str, Any]], list[dict[str, Any]] | None, float]] = []

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.0,
    ) -> LLMResponse:
        self.calls.append((copy.deepcopy(messages), copy.deepcopy(tools), temperature))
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


def _make_app(tmp_path: Path) -> tuple[Path, Task, Sandbox]:
    target = tmp_path / "targets" / "secret-target-name"
    target.mkdir(parents=True)
    (target / "app.js").write_text(
        "const a = runQuery(req.query.q);\n"
        "const b = eval(req.query.code);\n"
        "const c = render(req.query.name);\n",
        encoding="utf-8",
    )
    (target / "guard.js").write_text(
        "function sanitizeInput(value) {\n"
        "  return escapeHtml(String(value));\n"
        "}\n",
        encoding="utf-8",
    )
    (target / "package.json").write_text(
        json.dumps(
            {
                "name": "demo",
                "dependencies": {
                    "lodash": "4.17.15",
                },
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    task = Task(
        id="TASK-XYZ-999",
        split="dev",
        target="targets/secret-target-name",
        scope=[],
    )
    sandbox = Sandbox(target, scope=[])
    return tmp_path, task, sandbox


def _mock_osv_client(
    responses: dict[tuple[str, str, str], tuple[int, dict[str, Any]]],
) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == OSV_QUERY_URL
        body = json.loads(request.content.decode("utf-8"))
        key = (body["package"]["ecosystem"], body["package"]["name"], body["version"])
        status, payload = responses.get(key, (200, {}))
        return httpx.Response(status, json=payload)

    return httpx.Client(transport=httpx.MockTransport(handler))


def _verdict_resp(
    *,
    verdict: str,
    reason: str = "checked",
    file: str | None = None,
    line_start: int | None = None,
    line_end: int | None = None,
    evidence: str | None = None,
    input_tokens: int = 10,
    output_tokens: int = 5,
    latency_s: float = 0.5,
    cost_usd: float = 0.01,
) -> LLMResponse:
    args: dict[str, Any] = {"verdict": verdict, "reason": reason}
    if file is not None:
        args["file"] = file
    if line_start is not None:
        args["line_start"] = line_start
    if line_end is not None:
        args["line_end"] = line_end
    if evidence is not None:
        args["evidence"] = evidence
    return LLMResponse(
        text="",
        tool_calls=[{"id": "tc_v", "name": "submit_verdict", "args": args}],
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        latency_s=latency_s,
        cost_usd=cost_usd,
    )


def _sample_finding(
    vuln_class: VulnClass = VulnClass.XSS,
    line: int = 3,
    evidence: str = "const c = render(req.query.name);",
    explanation: str = "Potential XSS.",
) -> Finding:
    return Finding(
        vuln_class=vuln_class,
        file="app.js",
        line_start=line,
        line_end=line,
        evidence=evidence,
        severity=Severity.HIGH,
        explanation=explanation,
    )


def test_checker_system_prompt_exact_text() -> None:
    assert CHECKER_SYSTEM_PROMPT == EXPECTED_CHECKER_PROMPT


def test_false_with_valid_quote_drops_finding_and_checks_isolation(tmp_path: Path) -> None:
    repo_root, task, _sandbox = _make_app(tmp_path)
    snapshot_path = tmp_path / "data" / "osv_snapshot.json"
    # Reviewable sorted order: app.js, guard.js, package.json
    f_xss = _sample_finding()
    f_sql = _sample_finding(
        vuln_class=VulnClass.SQL_INJECTION,
        line=1,
        evidence="const a = runQuery(req.query.q);",
        explanation="SQLi finding.",
    )
    client = _FakeLLMClient(
        [
            # Pass 1
            LLMResponse(text=json.dumps([f_sql.model_dump(), f_xss.model_dump()]), input_tokens=10, output_tokens=5, latency_s=1.0, cost_usd=0.01),
            LLMResponse(text="[]", input_tokens=5, output_tokens=2, latency_s=0.5, cost_usd=0.01),
            LLMResponse(text="[]", input_tokens=5, output_tokens=2, latency_s=0.5, cost_usd=0.01),
            # Pass 2
            LLMResponse(text="```json\n[]\n```", input_tokens=8, output_tokens=3, latency_s=0.5, cost_usd=0.01),
            LLMResponse(text="```json\n[]\n```", input_tokens=5, output_tokens=2, latency_s=0.5, cost_usd=0.01),
            LLMResponse(text="```json\n[]\n```", input_tokens=5, output_tokens=2, latency_s=0.5, cost_usd=0.01),
            # Checker for f_sql: real
            _verdict_resp(verdict="real", reason="No sanitizer found", input_tokens=100, output_tokens=20, latency_s=1.2, cost_usd=0.05),
            # Checker for f_xss: reads guard.js, then calls submit_verdict false with valid quote
            LLMResponse(
                text="",
                tool_calls=[{"id": "tc_1", "name": "read_file", "args": {"path": "guard.js", "start": 1, "end": 10}}],
                input_tokens=80,
                output_tokens=15,
                latency_s=0.8,
                cost_usd=0.03,
            ),
            _verdict_resp(
                verdict="false",
                reason="Escaped in guard.js",
                file="guard.js",
                line_start=2,
                line_end=2,
                evidence="return escapeHtml(String(value));",
                input_tokens=90,
                output_tokens=25,
                latency_s=1.0,
                cost_usd=0.04,
            ),
        ]
    )
    osv = _mock_osv_client(
        {
            ("npm", "lodash", "4.17.15"): (
                200,
                {"vulns": [{"id": "GHSA-LODASH", "database_specific": {"severity": "HIGH"}}]},
            ),
        }
    )

    result = run_v4c(
        task,
        client,
        AgentConfig(repo_root=repo_root, traces_dir=tmp_path / "traces", run_id="v4c-valid"),
        snapshot_path=snapshot_path,
        http_client=osv,
    )

    # Kept: f_sql + OSV lodash (f_xss dropped; OSV finding never checked).
    assert result.stop_reason == "submitted"
    assert len(result.findings) == 2
    assert {f.vuln_class for f in result.findings} == {
        VulnClass.SQL_INJECTION,
        VulnClass.VULNERABLE_DEPENDENCY,
    }
    # 6 V4B calls + 1 checker call for f_sql + 2 checker calls for f_xss = 9
    assert len(client.calls) == 9
    assert result.steps == 9
    # V4B tokens = (15+7+7) + (11+7+7) = 54; checker tokens = 120 + 95 + 115 = 330
    assert result.tokens == 384
    assert result.latency_s == pytest.approx(3.5 + 3.0)
    assert result.cost == pytest.approx(0.06 + 0.12)

    # Checker prompt omits task id and target folder name, includes finding JSON and numbered file,
    # and does not offer check_dependencies.
    checker_msgs, checker_tools, _ = client.calls[6]
    assert checker_msgs[0] == {"role": "system", "content": CHECKER_SYSTEM_PROMPT}
    user_text = checker_msgs[1]["content"]
    assert "TASK-XYZ-999" not in user_text
    assert "secret-target-name" not in user_text
    assert "const a = runQuery(req.query.q);" in user_text
    assert "1| const a = runQuery(req.query.q);" in user_text
    tool_names = [t["name"] for t in (checker_tools or [])]
    assert set(tool_names) == {"list_files", "read_file", "grep_code", "submit_verdict"}
    assert "check_dependencies" not in tool_names

    # checks.json and finding_sources.json are saved and match surviving findings.
    checks = json.loads((result.trace_path / "checks.json").read_text(encoding="utf-8"))
    assert len(checks) == 2
    assert checks[0]["verdict"] == "real"
    assert checks[0]["kept"] is True
    assert checks[1]["verdict"] == "false"
    assert checks[1]["kept"] is False
    assert checks[1]["evidence"]["file"] == "guard.js"
    assert checks[1]["reason"] == "Escaped in guard.js"

    sources = json.loads((result.trace_path / "finding_sources.json").read_text(encoding="utf-8"))
    assert [s["source"] for s in sources] == ["pass1", "osv"]

    summary = json.loads((result.trace_path / "summary.json").read_text(encoding="utf-8"))
    assert summary["totals"]["steps"] == result.steps
    assert summary["totals"]["tokens"] == result.tokens
    assert summary["totals"]["cost"] == pytest.approx(result.cost)
    assert summary["totals"]["latency_s"] == pytest.approx(result.latency_s)
    assert summary["totals"]["findings"] == 2


def test_false_with_invalid_quote_keeps_finding(tmp_path: Path) -> None:
    _repo_root, _task, sandbox = _make_app(tmp_path)
    finding = _sample_finding()
    client = _FakeLLMClient(
        [
            _verdict_resp(
                verdict="false",
                reason="Claims nonexistent sanitizer",
                file="guard.js",
                line_start=2,
                line_end=2,
                evidence="return totallyMadeUpFunction(value);",
            )
        ]
    )
    outcome = check_finding(finding, sandbox, client)
    assert outcome.kept is True
    assert outcome.record["verdict"] == "false"
    assert outcome.record["kept"] is True
    assert "verify_error" in outcome.record


def test_unsure_keeps_finding(tmp_path: Path) -> None:
    _repo_root, _task, sandbox = _make_app(tmp_path)
    finding = _sample_finding()
    client = _FakeLLMClient(
        [_verdict_resp(verdict="unsure", reason="Could not trace middleware")]
    )
    outcome = check_finding(finding, sandbox, client)
    assert outcome.kept is True
    assert outcome.record["verdict"] == "unsure"
    assert outcome.record["kept"] is True


def test_bad_reply_keeps_finding(tmp_path: Path) -> None:
    _repo_root, _task, sandbox = _make_app(tmp_path)
    finding = _sample_finding()

    # Plain text reply with no tool call
    c1 = _FakeLLMClient([LLMResponse(text="probably false", input_tokens=5, output_tokens=5)])
    o1 = check_finding(finding, sandbox, c1)
    assert o1.kept is True
    assert o1.record["kept"] is True
    assert o1.record["verdict"] is None
    assert len(c1.calls) == 1

    # Invalid verdict value
    c2 = _FakeLLMClient([_verdict_resp(verdict="maybe", reason="hmm")])
    o2 = check_finding(finding, sandbox, c2)
    assert o2.kept is True
    assert o2.record["kept"] is True
    assert o2.record["verdict"] is None


def test_fifth_request_offers_only_submit_verdict_and_blocks_check_dependencies(tmp_path: Path) -> None:
    _repo_root, _task, sandbox = _make_app(tmp_path)
    finding = _sample_finding()
    client = _FakeLLMClient(
        [
            LLMResponse(text="", tool_calls=[{"id": "c1", "name": "list_files", "args": {}}]),
            LLMResponse(text="", tool_calls=[{"id": "c2", "name": "check_dependencies", "args": {"manifest_path": "package.json"}}]),
            LLMResponse(text="", tool_calls=[{"id": "c3", "name": "grep_code", "args": {"pattern": "escapeHtml"}}]),
            LLMResponse(text="", tool_calls=[{"id": "c4", "name": "read_file", "args": {"path": "guard.js", "start": 1, "end": 5}}]),
            _verdict_resp(verdict="unsure", reason="Done on step 5"),
        ]
    )
    outcome = check_finding(finding, sandbox, client)
    assert outcome.kept is True
    assert outcome.steps == 5
    assert len(client.calls) == 5

    # First 4 calls offer read tools + submit_verdict, without check_dependencies.
    for i in range(4):
        names = [t["name"] for t in (client.calls[i][1] or [])]
        assert set(names) == {"list_files", "read_file", "grep_code", "submit_verdict"}

    # 5th call offers only submit_verdict.
    fifth_names = [t["name"] for t in (client.calls[4][1] or [])]
    assert fifth_names == ["submit_verdict"]

    # Calling check_dependencies returned a tool error instead of executing it.
    tool_msgs = [m for m in client.calls[2][0] if m.get("role") == "tool" and m.get("name") == "check_dependencies"]
    assert len(tool_msgs) == 1
    assert "Tool error" in tool_msgs[0]["content"]


def test_token_limit_keeps_remaining_and_marks_partial(tmp_path: Path) -> None:
    repo_root, task, _sandbox = _make_app(tmp_path)
    snapshot_path = tmp_path / "data" / "osv_snapshot.json"
    f1 = _sample_finding(VulnClass.SQL_INJECTION, 1, "const a = runQuery(req.query.q);", "Bug 1")
    f2 = _sample_finding(VulnClass.CODE_INJECTION, 2, "const b = eval(req.query.code);", "Bug 2")

    client = _FakeLLMClient(
        [
            # Pass 1
            LLMResponse(text=json.dumps([f1.model_dump(), f2.model_dump()]), input_tokens=10, output_tokens=5),
            LLMResponse(text="[]", input_tokens=5, output_tokens=2),
            LLMResponse(text="[]", input_tokens=5, output_tokens=2),
            # Pass 2
            LLMResponse(text="```json\n[]\n```", input_tokens=5, output_tokens=2),
            LLMResponse(text="```json\n[]\n```", input_tokens=5, output_tokens=2),
            LLMResponse(text="```json\n[]\n```", input_tokens=5, output_tokens=2),
            # Checker for f1 spends the full 150000 checker token budget
            _verdict_resp(
                verdict="real",
                reason="Real bug",
                input_tokens=CHECKER_MAX_TOKENS_TOTAL,
                output_tokens=0,
            ),
        ]
    )
    osv = _mock_osv_client({("npm", "lodash", "4.17.15"): (200, {})})

    result = run_v4c(
        task,
        client,
        AgentConfig(repo_root=repo_root, traces_dir=tmp_path / "traces", run_id="v4c-cap"),
        snapshot_path=snapshot_path,
        http_client=osv,
    )

    assert result.stop_reason == "partial"
    assert len(result.findings) == 2
    assert len(client.calls) == 7  # f2 was not checked
    checks = json.loads((result.trace_path / "checks.json").read_text(encoding="utf-8"))
    assert len(checks) == 2
    assert checks[0]["verdict"] == "real"
    assert checks[0]["kept"] is True
    assert checks[1]["verdict"] is None
    assert checks[1]["kept"] is True
    assert "token limit" in checks[1]["reason"].lower()


def test_v4b_requests_unchanged_and_v4c_prefix_matches_v4b(tmp_path: Path) -> None:
    repo_root, task, _sandbox = _make_app(tmp_path)
    snap_b = tmp_path / "data" / "osv_b.json"
    snap_c = tmp_path / "data" / "osv_c.json"
    finding = _sample_finding()

    def v4b_responses() -> list[LLMResponse]:
        return [
            LLMResponse(text=json.dumps([finding.model_dump()]), input_tokens=10, output_tokens=5),
            LLMResponse(text="[]", input_tokens=5, output_tokens=2),
            LLMResponse(text="[]", input_tokens=5, output_tokens=2),
            LLMResponse(text="```json\n[]\n```", input_tokens=5, output_tokens=2),
            LLMResponse(text="```json\n[]\n```", input_tokens=5, output_tokens=2),
            LLMResponse(text="```json\n[]\n```", input_tokens=5, output_tokens=2),
        ]

    client_b = _FakeLLMClient(v4b_responses())
    client_c = _FakeLLMClient(
        [
            *v4b_responses(),
            _verdict_resp(verdict="real", reason="confirmed"),
        ]
    )
    osv_data = {
        ("npm", "lodash", "4.17.15"): (
            200,
            {"vulns": [{"id": "GHSA-LODASH", "database_specific": {"severity": "HIGH"}}]},
        ),
    }

    res_b = run_v4b(
        task,
        client_b,
        AgentConfig(repo_root=repo_root, traces_dir=tmp_path / "traces", run_id="v4b-ref"),
        snapshot_path=snap_b,
        http_client=_mock_osv_client(osv_data),
    )
    res_c = run_v4c(
        task,
        client_c,
        AgentConfig(repo_root=repo_root, traces_dir=tmp_path / "traces", run_id="v4c-ref"),
        snapshot_path=snap_c,
        http_client=_mock_osv_client(osv_data),
    )

    assert len(client_b.calls) == 6
    assert len(client_c.calls) == 7
    assert client_c.calls[:6] == client_b.calls
    assert not (res_b.trace_path / "checks.json").exists()
    assert (res_c.trace_path / "checks.json").is_file()


def test_daily_limit_error_propagates(tmp_path: Path) -> None:
    repo_root, task, _sandbox = _make_app(tmp_path)
    snapshot_path = tmp_path / "data" / "osv_snapshot.json"
    finding = _sample_finding()
    client = _FakeLLMClient(
        [
            LLMResponse(text=json.dumps([finding.model_dump()]), input_tokens=10, output_tokens=5),
            LLMResponse(text="[]", input_tokens=5, output_tokens=2),
            LLMResponse(text="[]", input_tokens=5, output_tokens=2),
            LLMResponse(text="```json\n[]\n```", input_tokens=5, output_tokens=2),
            LLMResponse(text="```json\n[]\n```", input_tokens=5, output_tokens=2),
            LLMResponse(text="```json\n[]\n```", input_tokens=5, output_tokens=2),
            DailyLimitError("quota exceeded"),
        ]
    )
    with pytest.raises(DailyLimitError, match="quota exceeded"):
        run_v4c(
            task,
            client,
            AgentConfig(repo_root=repo_root, traces_dir=tmp_path / "traces", run_id="v4c-err"),
            snapshot_path=snapshot_path,
            http_client=_mock_osv_client({("npm", "lodash", "4.17.15"): (200, {})}),
        )


def test_unreadable_cited_file_keeps_finding_without_calling_client(tmp_path: Path) -> None:
    _repo_root, _task, sandbox = _make_app(tmp_path)
    missing = Finding(
        vuln_class=VulnClass.XSS,
        file="does_not_exist.js",
        line_start=1,
        line_end=1,
        evidence="render(req.query.x);",
        severity=Severity.HIGH,
        explanation="Missing file.",
    )
    client = _FakeLLMClient([])
    outcome = check_finding(missing, sandbox, client)
    assert outcome.kept is True
    assert outcome.steps == 0
    assert outcome.tokens == 0
    assert client.calls == []


def test_run_py_routes_v4c_and_does_not_name_target(tmp_path: Path, monkeypatch) -> None:
    assert "V4C" in eval_run.VARIANTS
    assert "V4C" not in eval_run.VARIANTS_NAMING_TARGET

    repo_root, _task, _sandbox = _make_app(tmp_path)
    tasks_dev = repo_root / "tasks" / "dev"
    tasks_dev.mkdir(parents=True)
    (tasks_dev / "D4C.yaml").write_text(
        "id: D4C\nsplit: dev\ntarget: targets/secret-target-name\nscope: []\nground_truth: []\n",
        encoding="utf-8",
    )

    called: list[str] = []

    def fake_v4c(task, client, cfg):
        called.append("v4c")
        return RunResult(stop_reason="submitted", steps=3, trace_path=tmp_path / "t")

    monkeypatch.setattr(eval_run, "run_v4c", fake_v4c)

    def factory(provider: str, trial: int) -> LLMClient:
        c = _FakeLLMClient([])
        c.provider = provider
        c.model = PROVIDERS[provider]["model"]
        return c

    eval_run.run_eval(
        split="dev",
        models=["groq"],
        trials=1,
        variant="V4C",
        task_ids=["D4C"],
        out_csv=tmp_path / "V4C.csv",
        repo_root=repo_root,
        client_factory=factory,
        traces_dir=tmp_path / "traces",
    )
    assert called == ["v4c"]


def _opinion_resp(verdict: str, **overrides: Any) -> LLMResponse:
    args = {"attack": "Send a crafted name.", "stopped_by": "Step 2: escaping.", "verdict": verdict}
    args.update(overrides)
    return LLMResponse(
        text="",
        tool_calls=[{"id": "tc_o", "name": "submit_second_opinion", "args": args}],
        input_tokens=40,
        output_tokens=10,
        latency_s=0.25,
        cost_usd=0.02,
    )


def _false_verdict(**overrides: Any) -> LLMResponse:
    args: dict[str, Any] = {
        "verdict": "false",
        "reason": "Escaped in guard.js",
        "file": "guard.js",
        "line_start": 2,
        "line_end": 2,
        "evidence": "return escapeHtml(String(value));",
    }
    args.update(overrides)
    return _verdict_resp(**args)


def test_second_opinion_agree_drops_and_is_counted(tmp_path: Path) -> None:
    _repo_root, _task, sandbox = _make_app(tmp_path)
    client = _FakeLLMClient([_false_verdict(), _opinion_resp("agree")])
    outcome = check_finding(_sample_finding(), sandbox, client, second_opinion=True)

    assert outcome.kept is False
    assert outcome.steps == 2
    assert outcome.tokens == 15 + 50
    assert outcome.latency_s == pytest.approx(0.75)
    assert outcome.cost == pytest.approx(0.03)
    assert outcome.record["second_opinion"]["verdict"] == "agree"
    assert outcome.record["second_opinion"]["attack"] == "Send a crafted name."

    messages, tools, _ = client.calls[1]
    assert [m["role"] for m in messages] == ["system", "user"]
    assert messages[0]["content"] == SECOND_OPINION_SYSTEM_PROMPT
    assert [t["name"] for t in tools or []] == ["submit_second_opinion"]
    user_text = messages[1]["content"]
    assert user_text.index("Potential XSS.") < user_text.index("Escaped in guard.js")
    assert user_text.index("File: `app.js`") < user_text.index("File: `guard.js`")
    assert "secret-target-name" not in user_text


@pytest.mark.parametrize(
    "reply",
    [
        _opinion_resp("disagree"),
        _opinion_resp("unsure"),
        _opinion_resp("maybe"),
        _opinion_resp("agree", attack=""),
        _opinion_resp("agree", stopped_by=None),
        LLMResponse(text="I agree"),
        LLMResponse(text="", tool_calls=[{"id": "x", "name": "submit_second_opinion", "args": "agree"}]),
    ],
)
def test_anything_but_a_reasoned_agree_keeps_the_finding(tmp_path: Path, reply: LLMResponse) -> None:
    _repo_root, _task, sandbox = _make_app(tmp_path)
    client = _FakeLLMClient([_false_verdict(), reply])
    outcome = check_finding(_sample_finding(), sandbox, client, second_opinion=True)
    assert outcome.kept is True
    assert outcome.record["kept"] is True
    assert outcome.record["second_opinion"]["verdict"] != "agree"


@pytest.mark.parametrize(
    "first",
    [
        _verdict_resp(verdict="real"),
        _verdict_resp(verdict="unsure"),
        _false_verdict(evidence="return madeUp(value);"),
    ],
)
def test_second_opinion_only_asked_before_a_drop(tmp_path: Path, first: LLMResponse) -> None:
    _repo_root, _task, sandbox = _make_app(tmp_path)
    client = _FakeLLMClient([first])
    outcome = check_finding(_sample_finding(), sandbox, client, second_opinion=True)
    assert outcome.kept is True
    assert len(client.calls) == 1
    assert "second_opinion" not in outcome.record


def test_second_opinion_includes_a_shared_file_once(tmp_path: Path) -> None:
    _repo_root, _task, sandbox = _make_app(tmp_path)
    first = _false_verdict(
        file="app.js", line_start=1, line_end=1, evidence="const a = runQuery(req.query.q);"
    )
    client = _FakeLLMClient([first, _opinion_resp("disagree")])
    check_finding(_sample_finding(), sandbox, client, second_opinion=True)
    assert client.calls[1][0][1]["content"].count("File: `app.js`") == 1


def test_v4d_repeats_v4c_requests_and_differs_only_by_the_second_opinion(tmp_path: Path) -> None:
    repo_root, task, _sandbox = _make_app(tmp_path)
    empty = LLMResponse(text="[]", input_tokens=5, output_tokens=2)
    shared = [
        LLMResponse(text=json.dumps([_sample_finding().model_dump()]), input_tokens=10, output_tokens=5),
        *[empty] * 5,
        _false_verdict(),
    ]
    results = {}
    clients = {}
    for name, run, extra in (
        ("v4c", run_v4c, []),
        ("v4d", run_v4d, [_opinion_resp("disagree")]),
    ):
        clients[name] = _FakeLLMClient([*shared, *extra])
        results[name] = run(
            task,
            clients[name],
            AgentConfig(repo_root=repo_root, traces_dir=tmp_path / "traces", run_id=name),
            snapshot_path=tmp_path / f"osv_{name}.json",
            http_client=_mock_osv_client({}),
        )

    assert clients["v4d"].calls[:7] == clients["v4c"].calls
    assert len(clients["v4d"].calls) == 8
    assert results["v4c"].findings == []
    assert [f.vuln_class for f in results["v4d"].findings] == [VulnClass.XSS]
    assert results["v4d"].steps == results["v4c"].steps + 1
    assert results["v4d"].tokens == results["v4c"].tokens + 50
    assert eval_run.VARIANTS["V4D"] == {"runner": "v4d"}
