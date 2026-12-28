"""Unit tests for evals.score matching rules and metric calculations."""

from __future__ import annotations

import pytest

from agent.schema import BugLocation, Finding, GroundTruthBug, Severity, VulnClass
from evals.score import Score, score


def _finding(
    vuln_class: VulnClass = VulnClass.CLIENT_TRUSTED_VALUE,
    file: str = "routes/orders.js",
    line_start: int = 120,
    line_end: int = 122,
) -> Finding:
    return Finding(
        vuln_class=vuln_class,
        file=file,
        line_start=line_start,
        line_end=line_end,
        evidence="const total = req.body.total;",
        severity=Severity.HIGH,
        explanation="Test finding.",
    )


def _bug(
    bug_id: str = "CC1",
    vuln_class: VulnClass = VulnClass.CLIENT_TRUSTED_VALUE,
    file: str = "routes/orders.js",
    line_start: int = 120,
    line_end: int = 122,
    also_at: list[BugLocation] | None = None,
) -> GroundTruthBug:
    return GroundTruthBug(
        id=bug_id,
        vuln_class=vuln_class,
        file=file,
        line_start=line_start,
        line_end=line_end,
        also_at=also_at or [],
    )


def test_clean_hit() -> None:
    result = score([_finding()], [_bug()])
    assert isinstance(result, Score)
    assert result.tp == 1
    assert result.fp == 0
    assert result.near_miss == 0
    assert result.duplicates == 0
    assert result.misses == 0
    assert result.precision == 1.0
    assert result.recall == 1.0


def test_miss() -> None:
    result = score([], [_bug()])
    assert result.tp == 0
    assert result.fp == 0
    assert result.near_miss == 0
    assert result.duplicates == 0
    assert result.misses == 1
    assert result.precision is None
    assert result.recall == 0.0


def test_false_positive_wrong_file() -> None:
    finding = _finding(file="routes/menu.js", line_start=10, line_end=12)
    result = score([finding], [_bug()])
    assert result.tp == 0
    assert result.fp == 1
    assert result.near_miss == 0
    assert result.duplicates == 0
    assert result.misses == 1
    assert result.precision == 0.0
    assert result.recall == 0.0


def test_near_miss_by_class() -> None:
    finding = _finding(
        vuln_class=VulnClass.BROKEN_ACCESS_CONTROL,
        file="routes/orders.js",
        line_start=120,
        line_end=122,
    )
    result = score([finding], [_bug()])
    assert result.tp == 0
    assert result.fp == 0
    assert result.near_miss == 1
    assert result.duplicates == 0
    assert result.misses == 1
    assert result.precision is None
    assert result.recall == 0.0


def test_near_miss_by_line() -> None:
    # Bug is at 120-122; +/-5 window is [115, 127]. Line 128 is outside.
    finding = _finding(line_start=128, line_end=130)
    result = score([finding], [_bug()])
    assert result.tp == 0
    assert result.fp == 0
    assert result.near_miss == 1
    assert result.duplicates == 0
    assert result.misses == 1
    assert result.precision is None
    assert result.recall == 0.0


def test_window_boundary_exact_five_lines_is_hit() -> None:
    # Bug at 120-122: line 115 (120 - 5) and line 127 (122 + 5) must both hit.
    res_before = score([_finding(line_start=114, line_end=115)], [_bug()])
    assert res_before.tp == 1
    assert res_before.near_miss == 0

    res_after = score([_finding(line_start=127, line_end=129)], [_bug()])
    assert res_after.tp == 1
    assert res_after.near_miss == 0


def test_duplicate_ignored_not_fp() -> None:
    f1 = _finding(line_start=120, line_end=122)
    f2 = _finding(line_start=121, line_end=123)
    result = score([f1, f2], [_bug()])
    assert result.tp == 1
    assert result.fp == 0
    assert result.duplicates == 1
    assert result.near_miss == 0
    assert result.misses == 0
    assert result.precision == 1.0
    assert result.recall == 1.0


def test_cc1_vs_cc12_single_finding_matches_at_most_one_bug() -> None:
    cc1 = _bug("CC1", VulnClass.CLIENT_TRUSTED_VALUE, "routes/orders.js", 120, 122)
    cc12 = _bug("CC12", VulnClass.CLIENT_TRUSTED_VALUE, "routes/orders.js", 115, 117)
    # Finding at 118-120 overlaps both CC1's [115, 127] and CC12's [110, 122].
    finding = _finding(VulnClass.CLIENT_TRUSTED_VALUE, "routes/orders.js", 118, 120)

    result = score([finding], [cc1, cc12])
    assert result.tp == 1
    assert result.misses == 1
    assert result.fp == 0
    assert result.duplicates == 0
    assert result.recall == 0.5
    assert result.precision == 1.0


def test_cc1_vs_cc12_two_findings_closest_wins_each() -> None:
    cc1 = _bug("CC1", VulnClass.CLIENT_TRUSTED_VALUE, "routes/orders.js", 120, 122)
    cc12 = _bug("CC12", VulnClass.CLIENT_TRUSTED_VALUE, "routes/orders.js", 115, 117)
    f_cc1 = _finding(VulnClass.CLIENT_TRUSTED_VALUE, "routes/orders.js", 120, 122)
    f_cc12 = _finding(VulnClass.CLIENT_TRUSTED_VALUE, "routes/orders.js", 115, 117)

    result = score([f_cc1, f_cc12], [cc1, cc12])
    assert result.tp == 2
    assert result.misses == 0
    assert result.fp == 0
    assert result.duplicates == 0
    assert result.precision == 1.0
    assert result.recall == 1.0


def test_closest_by_line_wins_when_multiple_findings_match_one_bug() -> None:
    bug = _bug("CC1", VulnClass.CLIENT_TRUSTED_VALUE, "routes/orders.js", 120, 122)
    far_finding = _finding(VulnClass.CLIENT_TRUSTED_VALUE, "routes/orders.js", 115, 116)
    close_finding = _finding(VulnClass.CLIENT_TRUSTED_VALUE, "routes/orders.js", 121, 121)

    # Even though far_finding appears first, close_finding is closer by line and wins TP;
    # far_finding becomes a duplicate.
    result = score([far_finding, close_finding], [bug])
    assert result.tp == 1
    assert result.duplicates == 1
    assert result.fp == 0
    assert result.misses == 0


def test_clean_task_zero_findings() -> None:
    result = score([], [])
    assert result.tp == 0
    assert result.fp == 0
    assert result.near_miss == 0
    assert result.duplicates == 0
    assert result.misses == 0
    assert result.precision is None
    assert result.recall is None
    assert result.per_class == {}


def test_clean_task_two_false_positives() -> None:
    f1 = _finding(VulnClass.SQL_INJECTION, "routes/menu.js", 10, 12)
    f2 = _finding(VulnClass.XSS, "views/item.ejs", 50, 52)
    result = score([f1, f2], [])
    assert result.tp == 0
    assert result.fp == 2
    assert result.near_miss == 0
    assert result.duplicates == 0
    assert result.misses == 0
    assert result.precision == 0.0
    assert result.recall is None


def test_per_class_breakdown() -> None:
    gt = [
        _bug("CC1", VulnClass.CLIENT_TRUSTED_VALUE, "routes/orders.js", 120, 122),
        _bug("CC2", VulnClass.SQL_INJECTION, "routes/menu.js", 44, 48),
    ]
    findings = [
        _finding(VulnClass.CLIENT_TRUSTED_VALUE, "routes/orders.js", 120, 122),
        _finding(VulnClass.XSS, "views/item.ejs", 10, 12),
    ]
    result = score(findings, gt)

    assert result.tp == 1
    assert result.fp == 1
    assert result.misses == 1
    assert result.precision == pytest.approx(0.5)
    assert result.recall == pytest.approx(0.5)

    ctv = result.per_class[VulnClass.CLIENT_TRUSTED_VALUE]
    assert ctv.tp == 1 and ctv.fp == 0 and ctv.misses == 0
    assert ctv.precision == 1.0 and ctv.recall == 1.0

    sqli = result.per_class[VulnClass.SQL_INJECTION]
    assert sqli.tp == 0 and sqli.fp == 0 and sqli.misses == 1
    assert sqli.precision is None and sqli.recall == 0.0

    xss = result.per_class[VulnClass.XSS]
    assert xss.tp == 0 and xss.fp == 1 and xss.misses == 0
    assert xss.precision == 0.0 and xss.recall is None


def test_path_normalization_matches() -> None:
    finding = _finding(file=r".\routes\orders.js", line_start=120, line_end=122)
    bug = _bug(file="routes/orders.js", line_start=120, line_end=122)
    result = score([finding], [bug])
    assert result.tp == 1
    assert result.fp == 0


def test_also_at_hit_at_main_place() -> None:
    bug = _bug(
        "H1",
        VulnClass.SQL_INJECTION,
        "routes/a.js",
        10,
        12,
        also_at=[BugLocation(file="routes/b.js", line_start=40, line_end=42)],
    )
    result = score([_finding(VulnClass.SQL_INJECTION, "routes/a.js", 10, 12)], [bug])
    assert result.tp == 1
    assert result.duplicates == 0
    assert result.near_miss == 0
    assert result.fp == 0
    assert result.misses == 0


def test_also_at_hit_at_secondary_place() -> None:
    bug = _bug(
        "H1",
        VulnClass.SQL_INJECTION,
        "routes/a.js",
        10,
        12,
        also_at=[BugLocation(file="routes/b.js", line_start=40, line_end=42)],
    )
    result = score([_finding(VulnClass.SQL_INJECTION, "routes/b.js", 41, 41)], [bug])
    assert result.tp == 1
    assert result.duplicates == 0
    assert result.near_miss == 0
    assert result.fp == 0
    assert result.misses == 0


def test_also_at_findings_at_both_places_give_one_hit_and_one_duplicate() -> None:
    bug = _bug(
        "H1",
        VulnClass.SQL_INJECTION,
        "routes/a.js",
        10,
        12,
        also_at=[BugLocation(file="routes/b.js", line_start=40, line_end=42)],
    )
    f_main = _finding(VulnClass.SQL_INJECTION, "routes/a.js", 10, 12)
    f_alt = _finding(VulnClass.SQL_INJECTION, "routes/b.js", 40, 42)
    result = score([f_main, f_alt], [bug])
    assert result.tp == 1
    assert result.duplicates == 1
    assert result.near_miss == 0
    assert result.fp == 0
    assert result.misses == 0


def test_also_at_same_class_outside_every_window_is_near_miss() -> None:
    bug = _bug(
        "H1",
        VulnClass.SQL_INJECTION,
        "routes/a.js",
        10,
        12,
        also_at=[BugLocation(file="routes/b.js", line_start=40, line_end=42)],
    )
    # Line 80 is well outside [35, 47] in routes/b.js.
    result = score([_finding(VulnClass.SQL_INJECTION, "routes/b.js", 80, 82)], [bug])
    assert result.tp == 0
    assert result.duplicates == 0
    assert result.near_miss == 1
    assert result.fp == 0
    assert result.misses == 1


def test_also_at_two_bugs_sharing_a_file_match_one_to_one() -> None:
    b1 = _bug(
        "H1",
        VulnClass.XSS,
        "routes/a.js",
        10,
        12,
        also_at=[BugLocation(file="views/shared.html", line_start=50, line_end=52)],
    )
    b2 = _bug(
        "H2",
        VulnClass.XSS,
        "routes/b.js",
        20,
        22,
        also_at=[BugLocation(file="views/shared.html", line_start=56, line_end=58)],
    )
    f1 = _finding(VulnClass.XSS, "views/shared.html", 50, 52)
    f2 = _finding(VulnClass.XSS, "views/shared.html", 56, 58)
    result = score([f1, f2], [b1, b2])
    assert result.tp == 2
    assert result.duplicates == 0
    assert result.fp == 0
    assert result.misses == 0

    # A single finding in the overlapping zone matches at most one bug.
    single = score([_finding(VulnClass.XSS, "views/shared.html", 53, 55)], [b1, b2])
    assert single.tp == 1
    assert single.misses == 1
    assert single.fp == 0


def test_empty_also_at_behaves_as_before() -> None:
    bug = _bug("CC1", VulnClass.CLIENT_TRUSTED_VALUE, "routes/orders.js", 120, 122, also_at=[])
    assert bug.also_at == []
    assert score([_finding(line_start=120, line_end=122)], [bug]).tp == 1
    assert score([_finding(line_start=128, line_end=130)], [bug]).near_miss == 1
    assert score([_finding(file="other.js", line_start=120, line_end=122)], [bug]).fp == 1
