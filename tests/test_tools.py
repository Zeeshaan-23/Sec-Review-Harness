"""Unit tests for agent.tools sandboxed inspection tools and TOOL_SPECS."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent.tools import (
    MAX_GREP_HITS,
    MAX_LIST_FILES,
    MAX_READ_LINES,
    TOOL_SPECS,
    Sandbox,
    SandboxError,
    check_dependencies,
    grep_code,
    list_files,
    read_file,
)


def _make_sample_repo(tmp_path: Path) -> Path:
    root = tmp_path / "app"
    (root / "routes").mkdir(parents=True)
    (root / "views").mkdir(parents=True)

    (root / "routes" / "orders.js").write_text(
        "const express = require('express');\n"
        "const total = req.body.total;\n"
        "res.json({ ok: true });\n",
        encoding="utf-8",
    )
    (root / "routes" / "menu.js").write_text(
        "const sql = `SELECT * FROM items WHERE q = '${req.query.q}'`;\n",
        encoding="utf-8",
    )
    (root / "views" / "item.ejs").write_text(
        "<h1><%- item.name %></h1>\n",
        encoding="utf-8",
    )
    (root / "package.json").write_text(
        json.dumps(
            {
                "name": "sample",
                "dependencies": {
                    "lodash": "4.17.15",
                    "express": "4.21.2",
                },
            }
        ),
        encoding="utf-8",
    )
    (root / "requirements.txt").write_text(
        "# core deps\nPyYAML==5.3\nrequests==2.32.0\n",
        encoding="utf-8",
    )
    return root


def test_list_files_all_and_scoped(tmp_path: Path) -> None:
    root = _make_sample_repo(tmp_path)

    full = Sandbox(root)
    assert list_files(full) == [
        "package.json",
        "requirements.txt",
        "routes/menu.js",
        "routes/orders.js",
        "views/item.ejs",
    ]

    scoped = Sandbox(root, scope=["routes"])
    assert list_files(scoped) == [
        "routes/menu.js",
        "routes/orders.js",
    ]


def test_list_files_caps_at_300(tmp_path: Path) -> None:
    root = tmp_path / "many"
    root.mkdir()
    for i in range(MAX_LIST_FILES + 25):
        (root / f"file_{i:03d}.txt").write_text("x\n", encoding="utf-8")

    files = list_files(Sandbox(root))
    assert len(files) == MAX_LIST_FILES + 1
    assert "25" in files[-1]
    assert "omitted" in files[-1]


def test_sandbox_excludes_dirs_secrets_db_locks_and_binary(tmp_path: Path) -> None:
    root = _make_sample_repo(tmp_path)

    # 400 files inside node_modules must never crowd out routes/ and views/.
    nm = root / "node_modules" / "somepkg"
    nm.mkdir(parents=True)
    for i in range(400):
        (nm / f"dep_{i}.js").write_text("const secret = 'hidden_nm';\n", encoding="utf-8")

    for excluded_dir in (".git", ".venv", "venv", "__pycache__", "dist", "build", "coverage"):
        d = root / excluded_dir
        d.mkdir(parents=True)
        (d / "noise.txt").write_text("hidden_dir_marker\n", encoding="utf-8")

    excluded_files = [
        (".env", "API_KEY=hidden_env\n"),
        (".env.local", "API_KEY=hidden_env_local\n"),
        ("app.db", "hidden_db\n"),
        ("data.sqlite", "hidden_sqlite\n"),
        ("data.sqlite3", "hidden_sqlite3\n"),
        ("app.db-journal", "hidden_journal\n"),
        ("app.db-wal", "hidden_wal\n"),
        ("app.db-shm", "hidden_shm\n"),
        ("package-lock.json", '{"hidden": "hidden_lock"}\n'),
        ("yarn.lock", "# hidden_yarn\n"),
        ("pnpm-lock.yaml", "hidden_pnpm: true\n"),
    ]
    for name, content in excluded_files:
        (root / name).write_text(content, encoding="utf-8")
    (root / "blob.bin").write_bytes(b"hidden_bin\x00\x01\x02")
    (root / ".env.example").write_text("API_KEY=replace-me\n", encoding="utf-8")

    sb = Sandbox(root)
    listed = list_files(sb)

    assert "routes/orders.js" in listed
    assert "routes/menu.js" in listed
    assert "views/item.ejs" in listed
    assert ".env.example" in listed
    assert read_file(sb, ".env.example") == "1| API_KEY=replace-me"

    assert not any("node_modules" in p for p in listed)
    for name, _ in excluded_files:
        assert name not in listed
        with pytest.raises(SandboxError):
            read_file(sb, name)
    assert "blob.bin" not in listed
    with pytest.raises(SandboxError):
        read_file(sb, "blob.bin")
    with pytest.raises(SandboxError):
        read_file(sb, "node_modules/somepkg/dep_0.js")

    assert grep_code(sb, "hidden_") == []


def test_read_file_with_line_numbers_and_cap(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    lines = [f"line {i}" for i in range(1, 251)]
    (root / "big.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

    sb = Sandbox(root)
    snippet = read_file(sb, "big.txt", start=41, end=42)
    assert snippet == "41| line 41\n42| line 42"

    # Requesting more than 200 lines is capped at 200 lines.
    capped = read_file(sb, "big.txt", start=1, end=250).splitlines()
    assert len(capped) == MAX_READ_LINES
    assert capped[0] == "1| line 1"
    assert capped[-1] == "200| line 200"


def test_grep_code_and_cap(tmp_path: Path) -> None:
    root = _make_sample_repo(tmp_path)
    sb = Sandbox(root)

    hits = grep_code(sb, r"req\.(body|query)")
    assert hits == [
        "routes/menu.js:1: const sql = `SELECT * FROM items WHERE q = '${req.query.q}'`;",
        "routes/orders.js:2: const total = req.body.total;",
    ]

    single = grep_code(sb, r"req\.", path="routes/orders.js")
    assert single == ["routes/orders.js:2: const total = req.body.total;"]

    # Cap at 50 hits
    (root / "spam.txt").write_text("\n".join(["match_me"] * 80) + "\n", encoding="utf-8")
    capped_hits = grep_code(sb, r"match_me", path="spam.txt")
    assert len(capped_hits) == MAX_GREP_HITS


def test_check_dependencies_npm_and_pypi_local_only(tmp_path: Path) -> None:
    root = _make_sample_repo(tmp_path)
    sb = Sandbox(root)

    npm_vulns = check_dependencies(sb, "package.json")
    assert len(npm_vulns) == 1
    assert npm_vulns[0]["ecosystem"] == "npm"
    assert npm_vulns[0]["package"] == "lodash"
    assert npm_vulns[0]["version"] == "4.17.15"
    assert any(v["cve"] == "CVE-2020-8203" for v in npm_vulns[0]["vulnerabilities"])

    pypi_vulns = check_dependencies(sb, "requirements.txt")
    assert len(pypi_vulns) == 1
    assert pypi_vulns[0]["ecosystem"] == "pypi"
    assert pypi_vulns[0]["package"] == "PyYAML"
    assert pypi_vulns[0]["version"] == "5.3"
    assert any(v["cve"] == "CVE-2020-14343" for v in pypi_vulns[0]["vulnerabilities"])


def test_refuses_dotdot_and_out_of_scope_paths(tmp_path: Path) -> None:
    root = _make_sample_repo(tmp_path)
    sb = Sandbox(root, scope=["routes/orders.js"])

    with pytest.raises(SandboxError):
        read_file(sb, "../../etc/passwd")

    with pytest.raises(SandboxError):
        read_file(sb, "/etc/passwd")

    with pytest.raises(SandboxError):
        read_file(sb, "routes/menu.js")

    with pytest.raises(SandboxError):
        grep_code(sb, "SELECT", path="routes/menu.js")

    with pytest.raises(SandboxError):
        check_dependencies(sb, "package.json")


def test_refuses_symlink_pointing_outside_sandbox(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _make_sample_repo(tmp_path)
    outside_secret = tmp_path / "outside_secret.txt"
    outside_secret.write_text("TOP_SECRET_VALUE\n", encoding="utf-8")

    escape_link = root / "routes" / "leak.txt"
    try:
        escape_link.symlink_to(outside_secret)
    except OSError:
        # Unprivileged Windows cannot create symlinks; simulate an escaping symlink
        # by creating the file inside root and having resolve()/is_symlink() point outside.
        escape_link.write_text("TOP_SECRET_VALUE\n", encoding="utf-8")
        orig_resolve = Path.resolve
        orig_is_symlink = Path.is_symlink

        def fake_resolve(self: Path, strict: bool = False) -> Path:
            if self == escape_link:
                return outside_secret
            return orig_resolve(self, strict=strict)

        def fake_is_symlink(self: Path) -> bool:
            if self == escape_link:
                return True
            return orig_is_symlink(self)

        monkeypatch.setattr(Path, "resolve", fake_resolve)
        monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

    sb = Sandbox(root)
    with pytest.raises(SandboxError):
        read_file(sb, "routes/leak.txt")

    with pytest.raises(SandboxError):
        grep_code(sb, "TOP_SECRET_VALUE", path="routes/leak.txt")

    assert "routes/leak.txt" not in list_files(sb)
    assert grep_code(sb, "TOP_SECRET_VALUE") == []


def test_tool_specs_structure() -> None:
    names = [spec["name"] for spec in TOOL_SPECS]
    assert names == ["list_files", "read_file", "grep_code", "check_dependencies"]
    for spec in TOOL_SPECS:
        assert isinstance(spec["description"], str) and spec["description"]
        params = spec["parameters"]
        assert params["type"] == "object"
        assert isinstance(params["properties"], dict)
        assert isinstance(params["required"], list)
