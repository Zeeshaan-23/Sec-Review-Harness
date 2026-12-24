"""Tests for agent.schema validation, task loading, and finding parsing."""

import json
from pathlib import Path

from pydantic import ValidationError
import pytest

from agent.schema import (
    Finding,
    Severity,
    VulnClass,
    load_task,
    load_tasks,
    parse_findings,
)


def _valid_finding_dict(**overrides: object) -> dict[str, object]:
    data: dict[str, object] = {
        "vuln_class": "client_trusted_value",
        "file": "routes/orders.js",
        "line_start": 42,
        "line_end": 48,
        "evidence": "const total = req.body.total;",
        "severity": "high",
        "explanation": "The order total comes from the request body without recalculation.",
    }
    data.update(overrides)
    return data


def test_valid_finding() -> None:
    finding = Finding.model_validate(_valid_finding_dict())
    assert finding.vuln_class is VulnClass.CLIENT_TRUSTED_VALUE
    assert finding.severity is Severity.HIGH
    assert finding.file == "routes/orders.js"
    assert finding.line_start == 42
    assert finding.line_end == 48


def test_bad_severity_rejected() -> None:
    with pytest.raises(ValidationError):
        Finding.model_validate(_valid_finding_dict(severity="urgent"))


def test_line_start_greater_than_line_end_rejected() -> None:
    with pytest.raises(ValidationError, match="line_start"):
        Finding.model_validate(_valid_finding_dict(line_start=50, line_end=40))


@pytest.mark.parametrize(
    "bad_path",
    [
        "../secrets.js",
        "routes/../../etc/passwd",
        "C:\\repo\\routes\\orders.js",
        "D:routes/orders.js",
        "/etc/passwd",
    ],
)
def test_invalid_paths_rejected(bad_path: str) -> None:
    with pytest.raises(ValidationError):
        Finding.model_validate(_valid_finding_dict(file=bad_path))


def test_parse_findings_wrapped_in_code_block() -> None:
    payload = json.dumps([_valid_finding_dict()])
    reply = f"Here are the findings:\n```json\n{payload}\n```"
    result = parse_findings(reply)

    assert not result.bad_json
    assert result.error is None
    assert len(result.findings) == 1
    assert result.findings[0].vuln_class is VulnClass.CLIENT_TRUSTED_VALUE
    assert result.dropped == []


def test_parse_findings_drops_invalid_item_keeps_valid() -> None:
    good = _valid_finding_dict()
    bad = _valid_finding_dict(severity="extreme")
    reply = json.dumps([good, bad])

    result = parse_findings(reply)

    assert not result.bad_json
    assert len(result.findings) == 1
    assert len(result.dropped) == 1
    assert result.dropped[0].index == 1
    assert "severity" in result.dropped[0].reason.lower()


def test_parse_findings_bad_json() -> None:
    result = parse_findings("not valid json at all [")
    assert result.bad_json is True
    assert result.repaired is False
    assert result.findings == []
    assert result.error is not None


def test_parse_findings_repairs_invalid_backslash_escapes() -> None:
    raw = (
        '[{"vuln_class": "sql_injection", "file": "routes/orders.js", '
        '"line_start": 10, "line_end": 12, "evidence": "id = req.query.id", '
        '"severity": "high", "explanation": "Regex ^\\d+$ does not protect SQL."}]'
    )
    result = parse_findings(raw)
    assert result.bad_json is False
    assert result.repaired is True
    assert len(result.findings) == 1
    assert result.findings[0].explanation == "Regex ^\\d+$ does not protect SQL."


def test_parse_findings_valid_json_and_escaped_backslash_unchanged() -> None:
    payload = json.dumps([_valid_finding_dict(explanation="Already valid \\d pattern.")])
    result = parse_findings(payload)
    assert result.bad_json is False
    assert result.repaired is False
    assert len(result.findings) == 1
    assert result.findings[0].explanation == "Already valid \\d pattern."


def test_load_task_and_clean_app(tmp_path: Path) -> None:
    task_file = tmp_path / "clean_app.yaml"
    task_file.write_text(
        "\n".join(
            [
                "id: clean-01",
                "split: dev",
                "target: targets/clean_app",
                "scope:",
                "  - routes/index.js",
                "ground_truth: []",
            ]
        ),
        encoding="utf-8",
    )

    task = load_task(task_file)
    assert task.id == "clean-01"
    assert task.split == "dev"
    assert task.ground_truth == []


def test_load_task_malformed_names_file(tmp_path: Path) -> None:
    bad_file = tmp_path / "broken_task.yaml"
    bad_file.write_text("id: [unclosed", encoding="utf-8")

    with pytest.raises(ValueError, match="broken_task\\.yaml"):
        load_task(bad_file)


def test_load_tasks_rejects_duplicate_ids(tmp_path: Path) -> None:
    content = "id: dup-1\nsplit: dev\ntarget: targets/a\nscope: []\n"
    (tmp_path / "a.yaml").write_text(content, encoding="utf-8")
    (tmp_path / "b.yaml").write_text(content, encoding="utf-8")

    with pytest.raises(ValueError, match="dup-1"):
        load_tasks(tmp_path)
