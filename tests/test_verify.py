"""Unit tests for agent/verify.py."""

from __future__ import annotations

from pathlib import Path

from agent.schema import Finding, Severity, VulnClass
from agent.tools import Sandbox
from agent.verify import verify


def _make_sandbox(tmp_path: Path) -> Sandbox:
    root = tmp_path / "target"
    (root / "src").mkdir(parents=True)
    (root / "other").mkdir(parents=True)
    (root / "src" / "app.py").write_text(
        "\n".join(
            [
                "line1_setup()",
                "line2_header()",
                "line3_before()",
                "def login(user):",
                "    query = f\"SELECT * FROM users WHERE name = '{user}'\"",
                "    return db.execute(query)",
                "line7_after()",
                "line8_extra()",
                "line9_extra()",
                "line10_far_away = 'secret-far'",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "src" / "empty.py").write_text("", encoding="utf-8")
    (root / "other" / "secret.py").write_text("API_KEY = 'abc'\n", encoding="utf-8")
    return Sandbox(root, scope=["src"])


def _finding(**overrides: object) -> Finding:
    data: dict[str, object] = {
        "vuln_class": VulnClass.SQL_INJECTION,
        "file": "src/app.py",
        "line_start": 5,
        "line_end": 6,
        "evidence": "query = f\"SELECT * FROM users WHERE name = '{user}'\"",
        "severity": Severity.HIGH,
        "explanation": "Unsanitized user input interpolated into SQL query.",
    }
    data.update(overrides)
    return Finding(**data)  # type: ignore[arg-type]


def test_verify_ok(tmp_path: Path) -> None:
    sandbox = _make_sandbox(tmp_path)
    res = verify(_finding(), sandbox)
    assert res.ok is True
    assert res.failed_check is None


def test_verify_file_exists_missing_and_out_of_scope(tmp_path: Path) -> None:
    sandbox = _make_sandbox(tmp_path)

    missing = verify(_finding(file="src/does_not_exist.py"), sandbox)
    assert missing.ok is False
    assert missing.failed_check == "file_exists"

    out_of_scope = verify(_finding(file="other/secret.py"), sandbox)
    assert out_of_scope.ok is False
    assert out_of_scope.failed_check == "file_exists"

    directory = verify(_finding(file="src"), sandbox)
    assert directory.ok is False
    assert directory.failed_check == "file_exists"

    escape = Finding.model_construct(
        vuln_class=VulnClass.SQL_INJECTION,
        file="../outside.py",
        line_start=1,
        line_end=1,
        evidence="x",
        severity=Severity.LOW,
        explanation="escape",
    )
    escape_res = verify(escape, sandbox)
    assert escape_res.ok is False
    assert escape_res.failed_check == "file_exists"


def test_verify_line_range_checks(tmp_path: Path) -> None:
    sandbox = _make_sandbox(tmp_path)

    too_high = verify(_finding(line_start=5, line_end=99), sandbox)
    assert too_high.ok is False
    assert too_high.failed_check == "line_range"

    empty_file = verify(_finding(file="src/empty.py", line_start=1, line_end=1), sandbox)
    assert empty_file.ok is False
    assert empty_file.failed_check == "line_range"

    inverted = Finding.model_construct(
        vuln_class=VulnClass.SQL_INJECTION,
        file="src/app.py",
        line_start=6,
        line_end=4,
        evidence="db.execute",
        severity=Severity.HIGH,
        explanation="inverted lines",
    )
    inverted_res = verify(inverted, sandbox)
    assert inverted_res.ok is False
    assert inverted_res.failed_check == "line_range"


def test_verify_evidence_normalization_and_window(tmp_path: Path) -> None:
    sandbox = _make_sandbox(tmp_path)

    # Whitespace (newlines and multiple spaces) is normalized before matching.
    multiline_evidence = (
        "query   =   f\"SELECT * FROM users WHERE name = '{user}'\"\n"
        "      return   db.execute(query)"
    )
    assert verify(_finding(evidence=multiline_evidence), sandbox).ok is True

    # Evidence 3 lines before line_start (line 2 when line_start=5) is within window.
    within_before = verify(_finding(line_start=5, line_end=5, evidence="line2_header()"), sandbox)
    assert within_before.ok is True

    # Evidence 3 lines after line_end (line 9 when line_end=6) is within window.
    within_after = verify(_finding(line_start=6, line_end=6, evidence="line9_extra()"), sandbox)
    assert within_after.ok is True

    # Evidence 4 lines after line_end (line 10 when line_end=6) is outside window.
    outside_after = verify(
        _finding(line_start=6, line_end=6, evidence="line10_far_away = 'secret-far'"),
        sandbox,
    )
    assert outside_after.ok is False
    assert outside_after.failed_check == "evidence_match"

    # Completely fabricated evidence fails evidence_match.
    bogus = verify(_finding(evidence="os.system(user_input)"), sandbox)
    assert bogus.ok is False
    assert bogus.failed_check == "evidence_match"


def test_verify_evidence_multiline_gapped_order_and_min_alnum(tmp_path: Path) -> None:
    root = tmp_path / "js_target"
    root.mkdir(parents=True)
    (root / "orders.js").write_text(
        "\n".join(
            [
                "if (req.body.discount) {",
                "  total = req.body.total;",
                "}",
                "return saveOrder(total);",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    sandbox = Sandbox(root, scope=["orders.js"])

    # Skipping the "}" line passes when quoted lines match in order.
    skipped_brace = verify(
        _finding(
            file="orders.js",
            vuln_class=VulnClass.CLIENT_TRUSTED_VALUE,
            line_start=1,
            line_end=4,
            evidence="total = req.body.total;\nreturn saveOrder(total);",
        ),
        sandbox,
    )
    assert skipped_brace.ok is True

    # An invented line fails and names the missing line in reason.
    invented = verify(
        _finding(
            file="orders.js",
            vuln_class=VulnClass.CLIENT_TRUSTED_VALUE,
            line_start=1,
            line_end=4,
            evidence="total = req.body.total;\nconst fakeLine = 123;",
        ),
        sandbox,
    )
    assert invented.ok is False
    assert invented.failed_check == "evidence_match"
    assert "const fakeLine = 123;" in (invented.reason or "")

    # Shuffled lines fail and name the first line not found in order.
    shuffled = verify(
        _finding(
            file="orders.js",
            vuln_class=VulnClass.CLIENT_TRUSTED_VALUE,
            line_start=1,
            line_end=4,
            evidence="return saveOrder(total);\ntotal = req.body.total;",
        ),
        sandbox,
    )
    assert shuffled.ok is False
    assert shuffled.failed_check == "evidence_match"
    assert "total = req.body.total;" in (shuffled.reason or "")

    # A quote of only "}" has fewer than 4 letters/digits and fails.
    only_brace = verify(
        _finding(
            file="orders.js",
            vuln_class=VulnClass.CLIENT_TRUSTED_VALUE,
            line_start=3,
            line_end=3,
            evidence="}",
        ),
        sandbox,
    )
    assert only_brace.ok is False
    assert only_brace.failed_check == "evidence_match"
