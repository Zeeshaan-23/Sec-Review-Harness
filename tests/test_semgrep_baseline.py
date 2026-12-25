"""Tests for the Semgrep baseline using a saved sample report (Semgrep is not needed)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent.schema import GroundTruthBug, Task
from agent.tools import Sandbox
from evals.semgrep_baseline import build_row, convert, load_map

SAMPLE = json.loads((Path(__file__).parent / "data" / "semgrep_sample.json").read_text(encoding="utf-8"))


@pytest.fixture()
def target(tmp_path: Path) -> Path:
    (tmp_path / "views").mkdir()
    (tmp_path / "a.js").write_text("setCookie();\ndb.query('x' + id);\napp.post();\n", encoding="utf-8")
    (tmp_path / "views" / "b.ejs").write_text("<%- body %>\n", encoding="utf-8")
    return tmp_path


def test_convert_maps_rules_and_cwes_and_removes_repeats(target: Path) -> None:
    out = convert(SAMPLE, Sandbox(target), load_map())
    assert [(f.vuln_class.value, f.file, f.line_start) for f in out.findings] == [
        ("sql_injection", "a.js", 2),
        ("insecure_session_or_jwt", "a.js", 1),
        ("xss", "views/b.ejs", 1),
    ]
    assert out.findings[0].evidence == "db.query('x' + id);"
    assert out.findings[0].severity == "high"
    assert out.unmapped == ["javascript.express.security.audit.csurf-missing"]


def test_convert_keeps_only_files_in_scope(target: Path) -> None:
    out = convert(SAMPLE, Sandbox(target, scope=["views"]), load_map())
    assert [f.file for f in out.findings] == ["views/b.ejs"]
    assert out.unmapped == []


def test_unmapped_results_count_as_false_positives(target: Path) -> None:
    bug = GroundTruthBug(id="B1", vuln_class="sql_injection", file="a.js", line_start=2, line_end=2)
    task = Task(id="T1", split="dev", target="x", ground_truth=[bug])
    row = build_row(task, convert(SAMPLE, Sandbox(target), load_map()), seconds=1.0, commit="c", trace=Path("t"))
    # The cookie finding overlaps the bug's lines, so the contract calls it a near miss.
    assert (row["tp"], row["fp"], row["near_miss"], row["misses"]) == (1, 2, 1, 0)
    assert row["precision"] == "0.333333"
    assert row["stop_reason"] == "unmapped:1"
