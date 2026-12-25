"""Tests for scripts/compare.py using small sample CSVs (no network)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent.schema import GroundTruthBug, Task
from evals.run import _append_row
from scripts.compare import compare, select_tasks

BUGS = [
    GroundTruthBug(id="B1", vuln_class="xss", file="a.js", line_start=1, line_end=1),
    GroundTruthBug(id="B2", vuln_class="ssrf", file="b.js", line_start=1, line_end=1),
]
TASKS = [
    Task(id="D01", split="dev", target="x", scope=["a.js"], ground_truth=BUGS[:1]),
    Task(id="D09", split="dev", target="x", ground_truth=BUGS),
    Task(id="D10", split="dev", target="y"),
    Task(id="D11", split="dev", target="z", scope=["b.js"], ground_truth=BUGS[1:]),
    Task(id="D19", split="dev", target="z", ground_truth=BUGS),
]


def _write(path: Path, variant: str, found_per_trial: list[int], task: str = "D09") -> Path:
    total = 2 if task == "D09" else 1
    for trial, found in enumerate(found_per_trial, start=1):
        findings = [
            {"vuln_class": b.vuln_class.value, "file": b.file, "line_start": 1, "line_end": 1,
             "evidence": "x", "severity": "high", "explanation": "x"}
            for b in BUGS[:found]
        ]
        _append_row(path, {
            "run_id": f"{task}_{variant}_{trial}", "task": task, "model": "m", "variant": variant, "trial": trial,
            "tp": found, "fp": 1, "misses": total - found, "fabrication_rate": "0.5", "steps": 1,
            "tokens": 100, "latency_s": 1, "findings_json": json.dumps(findings),
        })
    return path


def _compare(paths: list[Path], group: str = "D09") -> str:
    return compare(paths, "m", "V0", "V0S", group, TASKS)


def test_separate_ranges_name_the_higher_variant(tmp_path: Path) -> None:
    out = _compare([_write(tmp_path / "a.csv", "V0", [0, 1, 0]), _write(tmp_path / "b.csv", "V0S", [2, 2, 2])])
    assert "Verdict: V0S has higher recall than V0" in out
    assert "recall per trial:      0.000, 0.500, 0.000" in out
    assert "0.167 (0.000-0.500)" in out
    assert "false positives:       3 in total" in out
    assert "fabrication rate:      0.500" in out
    assert "mean tokens per task:  100" in out
    table = {line.split()[0]: line.split()[1:] for line in out.splitlines() if line.startswith(("xss", "ssrf"))}
    assert table == {"xss": ["1/3", "3/3"], "ssrf": ["0/3", "3/3"]}


@pytest.mark.parametrize("b_found", [[1, 2, 2], [0, 2, 2]])
def test_touching_or_overlapping_ranges_are_not_proven(tmp_path: Path, b_found: list[int]) -> None:
    out = _compare([_write(tmp_path / "a.csv", "V0", [0, 1, 1]), _write(tmp_path / "b.csv", "V0S", b_found)])
    assert "Verdict: not proven (the recall ranges overlap)" in out


def test_fewer_than_three_trials_is_never_a_result(tmp_path: Path) -> None:
    out = _compare([_write(tmp_path / "a.csv", "V0", [0, 0, 0]), _write(tmp_path / "b.csv", "V0S", [2, 2])])
    assert "Verdict: not proven (V0S has 2 complete trial(s)" in out


def test_refuses_known_invalid_rows(tmp_path: Path) -> None:
    final = _write(tmp_path / "d09_final_answer.csv", "V0", [0, 0, 0])
    first = _write(tmp_path / "results.csv", "V0", [1, 1, 1], task="D01")
    for path in (final, first):
        with pytest.raises(ValueError, match="invalid"):
            _compare([path])
    # The D01-D08 rows in results.csv are fine.
    good = _write(tmp_path / "b.csv", "V0S", [1, 1, 1], task="D01")
    assert "on D01\n" in _compare([first, good], group="scoped")


def test_refuses_repeated_runs_and_missing_variants(tmp_path: Path) -> None:
    a = _write(tmp_path / "a.csv", "V0", [0, 0, 0])
    copy = _write(tmp_path / "copy.csv", "V0", [2, 2, 2])
    with pytest.raises(ValueError, match="appears twice"):
        _compare([a, copy])
    with pytest.raises(ValueError, match="No V0S rows"):
        _compare([a])


def test_groups_never_mix_two_apps() -> None:
    groups = {g: [t.id for t in select_tasks(TASKS, g)] for g in ("scoped", "D09", "notes-scoped", "D19")}
    assert groups == {"scoped": ["D01"], "D09": ["D09"], "notes-scoped": ["D11"], "D19": ["D19"]}
