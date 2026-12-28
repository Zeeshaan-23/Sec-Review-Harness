"""Offline unit tests for scripts/prepare_heldout.py."""

from __future__ import annotations

import pytest

from scripts.prepare_heldout import (
    clean_file_content,
    should_keep_path,
    strip_html_comments,
    strip_js_comments,
    validate_cleaned_files,
)


def test_js_comments_removed_line_count_kept_and_examples_survive() -> None:
    src = (
        "#!/usr/bin/env node\n"
        "// top comment\n"
        'const views = "app/views/**"; // trailing comment\n'
        'const db = "mongodb://localhost/test";\n'
        "const re = /([0-9]+)+\\#/;\n"
        "/* multi\n"
        "   line\n"
        "   comment */\n"
        "const tpl = `http://example.com // keep ${a /* drop */ + 1}`;\n"
        "const x = 1;"
    )
    cleaned = strip_js_comments(src)
    assert len(cleaned.split("\n")) == len(src.split("\n"))
    lines = cleaned.split("\n")
    assert lines[0] == "#!/usr/bin/env node"
    assert lines[1] == ""
    assert lines[2] == 'const views = "app/views/**";'
    assert lines[3] == 'const db = "mongodb://localhost/test";'
    assert lines[4] == "const re = /([0-9]+)+\\#/;"
    assert lines[5] == ""
    assert lines[6] == ""
    assert lines[7] == ""
    assert lines[8] == "const tpl = `http://example.com // keep ${a            + 1}`;"
    assert lines[9] == "const x = 1;"
    assert "// top comment" not in cleaned
    assert "trailing comment" not in cleaned
    assert "multi" not in cleaned
    assert "/* drop */" not in cleaned


def test_html_comments_removed_and_line_count_kept() -> None:
    src = (
        "<div>\n"
        "  <!-- single line hint -->\n"
        "  <p>ok</p>\n"
        "  <!-- line 1\n"
        "       line 2 -->\n"
        "  <span>end</span>\n"
        "</div>"
    )
    cleaned = strip_html_comments(src)
    assert len(cleaned.split("\n")) == len(src.split("\n"))
    assert "hint" not in cleaned
    assert "line 1" not in cleaned
    assert "line 2" not in cleaned
    assert "<p>ok</p>" in cleaned
    assert "<span>end</span>" in cleaned


def test_should_keep_path_filters_correctly() -> None:
    assert should_keep_path("server.js")
    assert should_keep_path("package.json")
    assert should_keep_path("artifacts/db-reset.js")
    assert should_keep_path("app/routes/index.js")
    assert should_keep_path("app/assets/js/main.js")
    assert should_keep_path("config/env/all.js")
    assert not should_keep_path("app/routes/tutorial.js")
    assert not should_keep_path("app/views/tutorial/a1.html")
    assert not should_keep_path("README.md")
    assert not should_keep_path("app/routes/")


def test_replacements_and_forbidden_term_validation() -> None:
    raw = 'name: "owasp-nodejs-goat", app: "NodeGoat", desc: "Node Goat"\n'
    cleaned = clean_file_content("app/data/meta.js", raw)
    assert cleaned == 'name: "retirement", app: "retirement", desc: "retirement"\n'

    # Validation catches forbidden terms and invalid package.json.
    originals = {"package.json": "{bad json\n", "a.js": "const x = 'vuln';\n"}
    bad_cleaned = {"package.json": "{bad json\n", "a.js": "const x = 'vuln';\n"}
    errors = validate_cleaned_files(originals, bad_cleaned)
    assert any("Expected 39 files" in e for e in errors)
    assert any("package.json is not valid JSON" in e for e in errors)
    assert any("forbidden term 'vuln'" in e for e in errors)
