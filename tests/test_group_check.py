"""Offline tests for agent/group_check.py and variants V5E and V5F."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agent import group_check
from agent.deps import run_v5e, run_v5f
from agent.group_check import check_findings_grouped, group_findings
from agent.llm import DailyLimitError, LLMResponse
from agent.loop import AgentConfig
from agent.prompts import GROUP_CHECKER_SYSTEM_PROMPT, GROUP_SECOND_OPINION_SYSTEM_PROMPT
from agent.schema import Finding, Severity, VulnClass
from agent.tools import Sandbox
from tests.test_check import _FakeLLMClient, _make_app, _sample_finding

GUARD_QUOTE = {
    "file": "guard.js",
    "line_start": 2,
    "line_end": 2,
    "evidence": "return escapeHtml(String(value));",
}


def _call(name: str, args: dict[str, Any], tokens: int = 10) -> LLMResponse:
    return LLMResponse(
        text="", tool_calls=[{"id": "t", "name": name, "args": args}], input_tokens=tokens
    )


def _verdicts(*entries: dict[str, Any], tokens: int = 10) -> LLMResponse:
    answers = {f"F{e['id'] + 1}": {k: v for k, v in e.items() if k != "id"} for e in entries}
    return _call("submit_verdicts", answers, tokens)


def _opinions(*pairs: tuple[int, str]) -> LLMResponse:
    return _call(
        "submit_second_opinions",
        {
            f"F{i + 1}": {"attack": "Send a script tag", "stopped_by": "Escaping", "verdict": v}
            for i, v in pairs
        },
    )


def _false(idx: int, **changes: Any) -> dict[str, Any]:
    return {"id": idx, "verdict": "disproved", "reason": "Escaped", **GUARD_QUOTE, **changes}


def _two_findings() -> list[Finding]:
    return [
        _sample_finding(),
        _sample_finding(VulnClass.CODE_INJECTION, 2, "const b = eval(req.query.code);"),
    ]


def test_one_conversation_and_drop_only_on_agree(tmp_path: Path) -> None:
    _root, _task, sandbox = _make_app(tmp_path)
    findings = _two_findings()
    client = _FakeLLMClient([_verdicts(_false(0), _false(1)), _opinions((0, "agree"), (1, "disagree"))])
    result = check_findings_grouped(findings, sandbox, client)
    assert result.kept_findings == [findings[1]]
    assert [r["kept"] for r in result.records] == [False, True]
    assert result.steps == 2 and result.tokens == 20

    checker, opinion = client.calls
    assert checker[0][0]["content"] == GROUP_CHECKER_SYSTEM_PROMPT
    assert checker[0][1]["content"].count("1| const a = runQuery") == 1
    assert "App map" not in checker[0][1]["content"]
    assert opinion[0][0]["content"] == GROUP_SECOND_OPINION_SYSTEM_PROMPT
    assert "2|   return escapeHtml(String(value));" in opinion[0][1]["content"]


@pytest.mark.parametrize(
    "entry",
    [
        _false(0, evidence="return madeUpCode(value);"),
        _false(0, reason=" "),
        {"id": 0, "verdict": "unsure", "reason": "?"},
    ],
)
def test_keeps_finding_without_proof_and_skips_second_opinion(
    tmp_path: Path, entry: dict[str, Any]
) -> None:
    _root, _task, sandbox = _make_app(tmp_path)
    client = _FakeLLMClient([_verdicts(entry)])
    result = check_findings_grouped([_sample_finding()], sandbox, client)
    assert len(result.kept_findings) == 1
    assert len(client.calls) == 1


def test_asks_again_for_missing_verdicts_only(tmp_path: Path) -> None:
    _root, _task, sandbox = _make_app(tmp_path)
    client = _FakeLLMClient(
        [
            _verdicts({"id": 1, "verdict": "real", "reason": "x"}),
            _verdicts({"id": 0, "verdict": "unsure", "reason": "y"}),
        ]
    )
    result = check_findings_grouped(_two_findings(), sandbox, client)
    assert [r["verdict"] for r in result.records] == ["unsure", "real"]
    first, second = client.calls
    assert (first[1] or [])[-1]["parameters"]["required"] == ["F1", "F2"]
    assert [t["name"] for t in second[1] or []] == ["submit_verdicts"]
    assert (second[1] or [])[0]["parameters"]["required"] == ["F1"]


def test_text_only_reply_is_asked_to_submit(tmp_path: Path) -> None:
    _root, _task, sandbox = _make_app(tmp_path)
    client = _FakeLLMClient(
        [LLMResponse(text="Looks real."), _verdicts({"id": 0, "verdict": "real", "reason": "x"})]
    )
    result = check_findings_grouped([_sample_finding()], sandbox, client)
    assert result.records[0]["verdict"] == "real"
    assert client.calls[1][0][-1]["role"] == "user"


@pytest.mark.parametrize(
    "entry",
    [
        {"id": 0, "reason": "no verdict given", **GUARD_QUOTE},
        {"id": 0, "verdict": "maybe", "reason": "?"},
        {"id": 0, "verdict": ["disproved"], "reason": "?"},
        {"id": 0, "verdict": "false", "reason": "old word", **GUARD_QUOTE},
    ],
)
def test_unusable_verdict_is_asked_again_then_kept(tmp_path: Path, entry: dict[str, Any]) -> None:
    _root, _task, sandbox = _make_app(tmp_path)
    good = _verdicts({"id": 0, "verdict": "real", "reason": "x"})
    result = check_findings_grouped(
        [_sample_finding()], sandbox, _FakeLLMClient([_verdicts(entry), good])
    )
    assert result.records[0]["verdict"] == "real"

    client = _FakeLLMClient([_verdicts(entry)] * 4)
    result = check_findings_grouped([_sample_finding()], sandbox, client)
    assert result.records[0]["verdict"] is None
    assert len(result.kept_findings) == 1 and len(client.calls) == 4


def test_missing_second_opinion_is_asked_again_then_kept(tmp_path: Path) -> None:
    _root, _task, sandbox = _make_app(tmp_path)
    text = LLMResponse(text="I agree with the checker.")
    client = _FakeLLMClient([_verdicts(_false(0)), text, _opinions((0, "agree"))])
    result = check_findings_grouped([_sample_finding()], sandbox, client)
    assert result.kept_findings == []
    assert "I agree with the checker." not in json.dumps(client.calls[2][0])

    client = _FakeLLMClient([_verdicts(_false(0)), text, text])
    result = check_findings_grouped([_sample_finding()], sandbox, client)
    assert len(result.kept_findings) == 1


def test_third_step_offers_only_submit(tmp_path: Path) -> None:
    _root, _task, sandbox = _make_app(tmp_path)
    look = _call("read_file", {"path": "guard.js"})
    client = _FakeLLMClient([look, look, _verdicts({"id": 0, "verdict": "real", "reason": "x"})])
    result = check_findings_grouped([_sample_finding()], sandbox, client)
    assert [t["name"] for t in client.calls[2][1] or []] == ["submit_verdicts"]
    assert "check_dependencies" not in [t["name"] for t in client.calls[0][1] or []]
    assert result.records[0]["verdict"] == "real"


def test_groups_pack_small_files_and_split_big_ones(tmp_path: Path) -> None:
    for name, lines in {"a.js": 10, "b.js": 10, "c.js": 700}.items():
        (tmp_path / name).write_text("line of code\n" * lines, encoding="utf-8")

    def finding(name: str) -> Finding:
        return Finding(
            vuln_class=VulnClass.XSS, file=name, line_start=1, line_end=1,
            evidence="line of code", severity=Severity.LOW, explanation="x",
        )

    findings = [finding(n) for n in ("c.js", "a.js", "gone.js", "b.js", *["c.js"] * 9)]
    groups, unreadable = group_findings(findings, Sandbox(tmp_path, scope=[]))
    assert list(unreadable) == [2]
    assert [list(g.files) for g in groups] == [["a.js", "b.js"], ["c.js"], ["c.js"]]
    assert [len(g.items) for g in groups] == [2, 8, 2]


def test_token_limit_keeps_the_rest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _root, _task, sandbox = _make_app(tmp_path)
    monkeypatch.setattr(group_check, "GROUP_MAX_FINDINGS", 1)
    monkeypatch.setattr(group_check, "MIN_TOKEN_LIMIT", 0)
    monkeypatch.setattr(group_check, "TOKEN_LIMIT_PER_FINDING", 5)
    client = _FakeLLMClient([_verdicts({"id": 0, "verdict": "real", "reason": "x"})])
    result = check_findings_grouped(_two_findings(), sandbox, client)
    assert result.partial and len(result.kept_findings) == 2
    assert result.records[1]["reason"].startswith("Skipped")


def test_daily_limit_propagates(tmp_path: Path) -> None:
    _root, _task, sandbox = _make_app(tmp_path)
    with pytest.raises(DailyLimitError):
        check_findings_grouped(
            [_sample_finding()], sandbox, _FakeLLMClient([DailyLimitError("limit")])
        )


@pytest.mark.parametrize(("runner", "has_map"), [(run_v5e, False), (run_v5f, True)])
def test_variants_differ_only_in_the_map(tmp_path: Path, runner: Any, has_map: bool) -> None:
    repo_root, task, sandbox = _make_app(tmp_path)
    (sandbox.root / "package.json").unlink()
    (sandbox.root / "guard.js").write_text('app.get("/x", check, page);\n', encoding="utf-8")
    finding = _sample_finding()
    empty = LLMResponse(text="[]")
    client = _FakeLLMClient(
        [
            LLMResponse(text=json.dumps([finding.model_dump()])), empty, empty, empty,
            _verdicts({"id": 0, "verdict": "real", "reason": "x"}),
        ]
    )
    result = runner(
        task, client, AgentConfig(repo_root=repo_root, traces_dir=tmp_path / "t", run_id="r")
    )
    assert result.findings == [finding]
    prompt = client.calls[4][0][1]["content"]
    assert ('1| app.get("/x", check, page);' in prompt) is has_map
    assert task.id not in prompt and "secret-target-name" not in prompt
