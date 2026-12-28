"""Offline tests for agent/app_map.py."""

from __future__ import annotations

from pathlib import Path

from agent.app_map import build_app_map
from agent.tools import Sandbox


def _sandbox(tmp_path: Path, files: dict[str, str]) -> Sandbox:
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return Sandbox(tmp_path, scope=[])


def test_express_routes_guards_and_real_line_numbers(tmp_path: Path) -> None:
    sandbox = _sandbox(
        tmp_path,
        {
            "routes.js": (
                'const helmet = require("helmet");\n'
                "app.use(helmet());\n"
                'app.get("/orders", needsLogin, showOrders);\n'
                'const name = app.get("title");\n'
            ),
            "auth.js": (
                "function needsLogin(req, res, next) {\n"
                "  if (!req.user) return res.redirect('/login');\n"
                "  next();\n"
                "}\n"
                "function showOrders(req, res) {}\n"
            ),
        },
    )
    app_map = build_app_map(sandbox)
    assert '3| app.get("/orders", needsLogin, showOrders);' in app_map
    assert "2| app.use(helmet());" in app_map
    assert "1| function needsLogin(req, res, next) {" in app_map
    assert "2|   if (!req.user) return res.redirect('/login');" in app_map
    # Not a route, not a guard, and an import: all left out.
    assert 'app.get("title")' not in app_map
    assert "function showOrders" not in app_map
    assert "require(" not in app_map


def test_express_method_style_guard(tmp_path: Path) -> None:
    sandbox = _sandbox(
        tmp_path,
        {
            "index.js": 'app.post("/pay", session.mustBeAdmin, pay.handle);\n',
            "session.js": "this.mustBeAdmin = (req, res, next) => {\n  next();\n};\n",
        },
    )
    app_map = build_app_map(sandbox)
    assert "1| this.mustBeAdmin = (req, res, next) => {" in app_map


def test_python_routes_include_signature_and_checks(tmp_path: Path) -> None:
    sandbox = _sandbox(
        tmp_path,
        {
            "api.py": (
                "from fastapi import APIRouter, Depends\n"
                'router = APIRouter(prefix="/notes")\n'
                '@router.get("/{note_id}", dependencies=[limit("a", 5)])\n'
                "def show(\n"
                "    note_id: int,\n"
                "    user=Depends(current_user),\n"
                "):\n"
                "    secret_body()\n"
            ),
            "deps.py": (
                "def current_user(request):\n"
                "    raise HTTPException(401)\n"
                "\n"
                "def limit(name, times):\n"
                "    return check\n"
            ),
            "web.py": '@app.route("/x")\n@login_required\ndef x():\n    pass\n',
        },
    )
    app_map = build_app_map(sandbox)
    for expected in (
        "6|     user=Depends(current_user),",
        "1| def current_user(request):",
        "4| def limit(name, times):",
        "2| @login_required",
    ):
        assert expected in app_map
    assert "secret_body" not in app_map
    assert "import APIRouter" not in app_map


def test_empty_without_routes_and_cut_when_too_long(tmp_path: Path) -> None:
    assert build_app_map(_sandbox(tmp_path / "a", {"x.js": "const a = 1;\n"})) == ""
    many = "".join(f'app.get("/p{i}", guard, page{i});\n' for i in range(200))
    app_map = build_app_map(_sandbox(tmp_path / "b", {"x.js": many}), max_chars=500)
    assert len(app_map) < 650
    assert "map cut short" in app_map


def test_alias_leads_to_the_real_guard(tmp_path: Path) -> None:
    sandbox = _sandbox(
        tmp_path,
        {
            "index.js": (
                "const needsLogin = session.checkLogin;\n"
                'app.get("/pay", needsLogin, showPay);\n'
            ),
            "session.js": "this.checkLogin = (req, res, next) => {\n  next();\n};\n",
        },
    )
    assert "1| this.checkLogin = (req, res, next) => {" in build_app_map(sandbox)
