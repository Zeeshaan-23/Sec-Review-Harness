"""Offline tests for agent/merge.py, merged scoring and variant V6."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agent.deps import run_v6
from agent.llm import LLMResponse
from agent.loop import AgentConfig
from agent.merge import merge_repeats
from agent.schema import (
    Finding,
    GroundTruthBug,
    MergedFinding,
    Severity,
    VulnClass,
    load_finding,
)
from evals.score import score
from tests.test_check import _FakeLLMClient, _make_app, _sample_finding


def _finding(file: str, line: int, vuln_class: VulnClass = VulnClass.XSS) -> Finding:
    return Finding(
        vuln_class=vuln_class, file=file, line_start=line, line_end=line,
        evidence="some code", severity=Severity.HIGH, explanation="x",
    )


def _groups(groups: Any) -> LLMResponse:
    call = {"id": "t", "name": "submit_groups", "args": {"groups": groups}}
    return LLMResponse(text="", tool_calls=[call], input_tokens=7)


FINDINGS = [
    _finding("a.js", 1),
    _finding("b.js", 50),
    _finding("a.js", 1, VulnClass.SQL_INJECTION),
    _finding("c.js", 9, VulnClass.SQL_INJECTION),
    _finding("package.json", 3, VulnClass.VULNERABLE_DEPENDENCY),
]


def test_merges_and_keeps_every_place(tmp_path: Path) -> None:
    client = _FakeLLMClient([_groups([["F2", "F1"]])])
    merged, usage = merge_repeats(FINDINGS, client, trace_path=tmp_path / "m.jsonl")
    assert [f.file for f in merged] == ["b.js", "a.js", "c.js", "package.json"]
    assert isinstance(merged[0], MergedFinding) and merged[0].repeats == [FINDINGS[0]]
    assert (usage.steps, usage.tokens) == (1, 7)
    assert "package.json" not in client.calls[0][0][1]["content"]
    assert load_finding(json.loads(json.dumps(merged[0].model_dump()))) == merged[0]
    assert type(load_finding(FINDINGS[0].model_dump())) is Finding


@pytest.mark.parametrize(
    ("groups", "places"),
    [
        ([["F1", "F3"]], [["F1", "F3"]]),  # Another class on the same lines is allowed.
        ([["F1", "F4"], ["F4", "F3"]], [["F4", "F3"]]),  # Another class elsewhere is not.
        ([["F1", "F2"], ["F2", "F3"]], [["F1", "F2"]]),  # Each finding is used once.
        ([["F1", "F5", "F9", 3], "F1", ["F2"]], []),  # Unknown names and packages.
        (None, []),
    ],
)
def test_code_limits_what_can_be_merged(groups: Any, places: list[list[str]]) -> None:
    merged, _usage = merge_repeats(FINDINGS, _FakeLLMClient([_groups(groups)]))
    names = {id(f): f"F{i + 1}" for i, f in enumerate(FINDINGS)}
    by_value = {f.model_dump_json(): names[id(f)] for f in FINDINGS}
    got = [
        [
            by_value[Finding(**f.model_dump(exclude={"repeats"})).model_dump_json()],
            *(by_value[r.model_dump_json()] for r in f.repeats),
        ]
        for f in merged
        if isinstance(f, MergedFinding)
    ]
    assert got == places


def test_no_usable_reply_or_single_finding_changes_nothing() -> None:
    merged, _usage = merge_repeats(FINDINGS, _FakeLLMClient([LLMResponse(text="none")]))
    assert merged == FINDINGS
    assert merge_repeats(FINDINGS[:1], _FakeLLMClient([]))[0] == FINDINGS[:1]


def test_a_merged_finding_can_match_only_one_bug() -> None:
    bugs = [
        GroundTruthBug(id=f"B{n}", vuln_class=VulnClass.XSS, file=file, line_start=line, line_end=line)
        for n, (file, line) in enumerate([("a.js", 1), ("b.js", 50)])
    ]
    apart = score(FINDINGS[:2], bugs)
    wrongly_merged = MergedFinding(**FINDINGS[0].model_dump(), repeats=[FINDINGS[1]])
    together = score([wrongly_merged], bugs)
    assert (apart.tp, apart.misses) == (2, 0)
    assert (together.tp, together.misses, together.fp) == (1, 1, 0)

    repeat_elsewhere = MergedFinding(**_finding("view.html", 8).model_dump(), repeats=[FINDINGS[0]])
    assert (score([repeat_elsewhere], bugs[:1]).tp, score([repeat_elsewhere], []).fp) == (1, 1)


def test_v6_merges_after_checking(tmp_path: Path) -> None:
    repo_root, task, sandbox = _make_app(tmp_path)
    (sandbox.root / "package.json").unlink()
    found = [_sample_finding(), _sample_finding(line=1, evidence="const a = runQuery(req.query.q);")]
    empty = LLMResponse(text="[]")
    real = {"verdict": "real", "reason": "x"}
    client = _FakeLLMClient(
        [
            LLMResponse(text=json.dumps([f.model_dump() for f in found])), empty, empty, empty,
            LLMResponse(
                text="",
                tool_calls=[{"id": "t", "name": "submit_verdicts", "args": {"F1": real, "F2": real}}],
            ),
            _groups([["F1", "F2"]]),
        ]
    )
    result = run_v6(
        task, client, AgentConfig(repo_root=repo_root, traces_dir=tmp_path / "t", run_id="r")
    )
    assert len(result.findings) == 1 and result.steps == 6 and result.fabricated_count == 0
    sources = json.loads((result.trace_path / "finding_sources.json").read_text(encoding="utf-8"))
    assert [s["source"] for s in sources] == ["pass1", "pass1"]
