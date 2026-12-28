"""Offline tests for scripts/review.py."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent.llm import DailyLimitError, LLMResponse
from agent.schema import VulnClass
from scripts import review
from tests.test_check import _FakeLLMClient, _sample_finding
from tests.test_group_check import _false, _opinions, _verdicts


def _app(tmp_path: Path) -> Path:
    app = tmp_path / "outside" / "my-app"
    app.mkdir(parents=True)
    (app / "app.js").write_text(
        "const a = runQuery(req.query.q);\n"
        "const b = eval(req.query.code);\n"
        "const c = render(req.query.name);\n",
        encoding="utf-8",
    )
    (app / "guard.js").write_text(
        "function sanitizeInput(value) {\n  return escapeHtml(String(value));\n}\n",
        encoding="utf-8",
    )
    (app / ".env").write_text("KEY=do-not-send\n", encoding="utf-8")
    return app


def test_report_lists_bugs_crossed_off_items_and_gaps(tmp_path: Path) -> None:
    app = _app(tmp_path)
    before = {p: p.read_bytes() for p in app.iterdir()}
    bug = _sample_finding(
        VulnClass.CODE_INJECTION, 2, "const b = eval(req.query.code);", "Runs user code."
    )
    empty = LLMResponse(text="[]")
    client = _FakeLLMClient(
        [
            LLMResponse(text=json.dumps([_sample_finding().model_dump(), bug.model_dump()])),
            empty,
            LLMResponse(text="not json"),
            empty,
            _verdicts(_false(0), {"id": 1, "verdict": "real", "reason": "x"}),
            _opinions((0, "agree")),
        ]
    )
    path, result = review.review_folder(app, client, reviews_dir=tmp_path / "reviews")
    text = path.read_text(encoding="utf-8")
    assert result.findings == [bug]
    assert "## Possible bugs (1)" in text and "`app.js:2`" in text and "Runs user code." in text
    assert "## Crossed off the list (1)" in text and "proof at `guard.js:2`" in text
    assert "The reply about `app.js` in the second search could not be read." in text
    assert "do-not-send" not in json.dumps([call[0] for call in client.calls])
    assert {p: p.read_bytes() for p in app.iterdir()} == before


def test_quick_mode_searches_once(tmp_path: Path) -> None:
    client = _FakeLLMClient([LLMResponse(text="[]"), LLMResponse(text="[]")])
    path, _result = review.review_folder(
        _app(tmp_path), client, quick=True, reviews_dir=tmp_path / "reviews"
    )
    assert "None found." in path.read_text(encoding="utf-8")
    assert len(client.calls) == 2


def test_exit_codes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(review, "REVIEWS_DIR", tmp_path / "reviews")
    assert review.main([str(tmp_path / "missing")]) == 1
    client = _FakeLLMClient([DailyLimitError("limit")])
    monkeypatch.setattr(review, "get_client", lambda _name: client)
    assert review.main([str(_app(tmp_path))]) == 3
    (tmp_path / "empty").mkdir()
    assert review.main([str(tmp_path / "empty")]) == 1
    monkeypatch.setattr(review, "get_client", lambda _name: None)
    assert review.main([str(tmp_path / "empty")]) == 1
