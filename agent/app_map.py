"""Build a small map of a web app: its routes, app-wide checks and guard functions.

Plain code writes the map, so it costs no model tokens to make. Every line is copied
from the source with its real line number, so a model can quote it as evidence.
Supports Express-style JavaScript/TypeScript and FastAPI/Flask-style Python.
"""

from __future__ import annotations

from pathlib import PurePosixPath
import re

from agent.split import collect_reviewable_files
from agent.tools import Sandbox

MAX_MAP_CHARS = 9000
MAX_STATEMENT_LINES = 8
MAX_GUARD_LINES = 14

JS_EXTENSIONS = frozenset({".js", ".mjs", ".cjs", ".ts"})
PY_EXTENSIONS = frozenset({".py"})

_JS_ROUTE_RE = re.compile(
    r"^\s*(?:\w+\.)*(?:app|server|\w*router)\.(?:use|all|get|post|put|patch|delete|route)\(",
    re.IGNORECASE,
)
# Express also uses app.get("name") to read a setting.
_JS_SETTING_RE = re.compile(r"\.get\(\s*[\"'`][^\"'`]*[\"'`]\s*\)")
_JS_INLINE_HANDLER_RE = re.compile(r"=>|\bfunction\b")
_PY_ROUTE_RE = re.compile(
    r"^\s*@\w+(?:\.\w+)*\.(?:get|post|put|patch|delete|route|api_route|before_request|middleware)\b"
)
_PY_WIRING_RE = re.compile(
    r"\b(?:FastAPI|APIRouter|Flask|Blueprint|include_router|register_blueprint|add_middleware)\("
    r"|^\w+\s*=\s*Annotated\[.*\bDepends\("
)
_IDENTIFIER_RE = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*")
_STRING_RE = re.compile(r"\"[^\"\n]*\"|'[^'\n]*'|`[^`\n]*`")
# Names in Depends(name) and check factories called directly in dependencies=[name(...)].
_DEPENDS_RE = re.compile(r"\bDepends\(\s*([\w.]+)|[\[,]\s*(?!Depends\b)([a-z_]\w*)\(")
_PY_DECORATOR_RE = re.compile(r"^\s*@([\w.]+)")

_ALIAS_RE = re.compile(r"^\s*(?:const|let|var)\s+(\w+)\s*=\s*(?:\w+\.)+(\w+)\s*;?\s*$")

Row = tuple[int, str]


def _statement(lines: list[str], start: int) -> list[Row]:
    """Return numbered lines from `start` until its brackets close or a handler body begins."""
    rows: list[Row] = []
    depth = 0
    for idx in range(start, min(len(lines), start + MAX_STATEMENT_LINES)):
        line = lines[idx]
        rows.append((idx + 1, line))
        bare = _STRING_RE.sub("", line)
        if _JS_INLINE_HANDLER_RE.search(bare):
            break
        depth += sum(bare.count(c) for c in "([{") - sum(bare.count(c) for c in ")]}")
        if depth <= 0:
            break
    return rows


def _js_guard_names(rows: list[Row]) -> set[str]:
    """Return names passed to a route or app.use call, without the path and route object."""
    text = _STRING_RE.sub("", "\n".join(line for _, line in rows))
    inside = text.split("(", 1)[1] if "(" in text else ""
    inside = _JS_INLINE_HANDLER_RE.split(inside)[0]
    names = _IDENTIFIER_RE.findall(inside)
    if not re.search(r"\.use\(", text):
        names = names[:-1]  # The last name is the page's own handler, not a guard.
    return {name.rsplit(".", 1)[-1] for name in names}


def _python_route(lines: list[str], start: int) -> list[Row]:
    """Return a route's decorators and its full `def` signature."""
    rows: list[Row] = []
    in_def = False
    depth = 0
    for idx in range(start, min(len(lines), start + 3 * MAX_STATEMENT_LINES)):
        line = lines[idx]
        rows.append((idx + 1, line))
        bare = _STRING_RE.sub("", line)
        depth += sum(bare.count(c) for c in "([{") - sum(bare.count(c) for c in ")]}")
        in_def = in_def or bool(re.match(r"\s*(?:async\s+)?def\s", line))
        if in_def and depth <= 0:
            break
    return rows


def _alias_targets(names: set[str], sources: dict[str, list[str]]) -> set[str]:
    """Return real names behind aliases such as `const isLoggedIn = session.checkLogin;`."""
    return {
        match[2]
        for lines in sources.values()
        for line in lines
        if (match := _ALIAS_RE.match(line)) and match[1] in names
    }


def _definition_re(name: str) -> re.Pattern[str]:
    escaped = re.escape(name)
    return re.compile(
        rf"^\s*(?:export\s+)?(?:async\s+)?(?:function|def)\s+{escaped}\s*\("
        rf"|(?:^|[\s.]){escaped}\s*[:=]\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>|\w+\s*=>)"
        rf"|^\s*(?:const|let|var)\s+{escaped}\s*=\s*(?!require\b)[\w.]+\("
    )


def _body(lines: list[str], start: int) -> list[Row]:
    """Return a definition's lines, up to the first line back at its own indentation."""
    indent = len(lines[start]) - len(lines[start].lstrip())
    rows: list[Row] = [(start + 1, lines[start])]
    for idx in range(start + 1, min(len(lines), start + MAX_GUARD_LINES)):
        line = lines[idx]
        if line.strip():
            back = len(line) - len(line.lstrip()) <= indent
            closing = line.lstrip()[0] in ")]}"
            if back and not closing:
                break
            rows.append((idx + 1, line))
            if back and not line.rstrip().endswith((":", "{")):
                break
    return rows


def build_app_map(sandbox: Sandbox, *, max_chars: int = MAX_MAP_CHARS) -> str:
    """Return the map as text, or an empty string when no routes were found."""
    sources: dict[str, list[str]] = {}
    for rel_posix, path in collect_reviewable_files(sandbox):
        if PurePosixPath(rel_posix).suffix.lower() in JS_EXTENSIONS | PY_EXTENSIONS:
            sources[rel_posix] = path.read_text(encoding="utf-8", errors="replace").splitlines()

    blocks: list[tuple[str, list[Row]]] = []
    guards: set[str] = set()
    covered: set[tuple[str, int]] = set()

    def _add(rel_posix: str, rows: list[Row]) -> None:
        fresh = [r for r in rows if (rel_posix, r[0]) not in covered and r[1].strip()]
        covered.update((rel_posix, r[0]) for r in rows)
        if fresh:
            blocks.append((rel_posix, fresh))

    for rel_posix, lines in sources.items():
        is_python = PurePosixPath(rel_posix).suffix.lower() in PY_EXTENSIONS
        for idx, line in enumerate(lines):
            if (rel_posix, idx + 1) in covered:
                continue
            if is_python:
                if _PY_ROUTE_RE.search(line):
                    rows = _python_route(lines, idx)
                    decorators = [m[1] for _, t in rows if (m := _PY_DECORATOR_RE.match(t))]
                    guards.update(d for d in decorators if "." not in d)
                elif _PY_WIRING_RE.search(line) and "import" not in line:
                    rows = _statement(lines, idx)
                else:
                    continue
                guards.update(
                    (depends or factory).rsplit(".", 1)[-1]
                    for _, text in rows
                    for depends, factory in _DEPENDS_RE.findall(text)
                )
                _add(rel_posix, rows)
            elif _JS_ROUTE_RE.search(line) and not _JS_SETTING_RE.search(line):
                rows = _statement(lines, idx)
                guards.update(_js_guard_names(rows))
                _add(rel_posix, rows)

    if not blocks:
        return ""

    guard_start = len(blocks)
    guards |= _alias_targets(guards, sources)
    patterns = [_definition_re(name) for name in sorted(guards) if len(name) > 2]
    for rel_posix, lines in sources.items():
        for idx, line in enumerate(lines):
            if any(p.search(line) for p in patterns):
                _add(rel_posix, _body(lines, idx))

    parts: list[str] = []
    used = 0
    last_file = ""
    for number, (rel_posix, rows) in enumerate(blocks):
        header = ""
        if number == 0:
            header += "Routes and app-wide checks:\n"
        if number == guard_start:
            header += "\nChecks used by those routes:\n"
            last_file = ""
        if rel_posix != last_file:
            header += f"[{rel_posix}]\n"
            last_file = rel_posix
        text = header + "\n".join(f"{lineno}| {line}" for lineno, line in rows)
        if used + len(text) > max_chars:
            parts.append("(map cut short: the app has more routes or checks than fit here)")
            break
        parts.append(text)
        used += len(text) + 1
    return "\n".join(parts)
