"""Download and clean a held-out copy of OWASP NodeGoat into targets/retirement.

Usage:
    python scripts/prepare_heldout.py
"""

from __future__ import annotations

import io
import json
from pathlib import Path
import re
import shutil
import sys
import zipfile

import httpx

PROJECT_ROOT = Path(__file__).resolve().parent.parent
NODEGOAT_COMMIT = "c5cb68a7084e4ae7dcc60e6a98768720a81841e8"
NODEGOAT_ZIP_URL = f"https://codeload.github.com/OWASP/NodeGoat/zip/{NODEGOAT_COMMIT}"
TARGET_DIR = PROJECT_ROOT / "targets" / "retirement"
EXPECTED_FILE_COUNT = 39

KEEP_EXACT = frozenset(
    {
        "server.js",
        "package.json",
        "docker-compose.yml",
        "Gruntfile.js",
        "artifacts/db-reset.js",
    }
)

KEEP_PREFIXES = (
    "app/data/",
    "app/routes/",
    "app/views/",
    "app/assets/js/",
    "config/",
)

BLANK_LINES: dict[str, tuple[int, ...]] = {
    "app/routes/index.js": (8, 79),
    "package.json": (5, 25, 26, 27, 63),
    "app/views/login.html": (7, 10, 34, 45, 46, 47, 48, 49, 67, 79, 80),
    "app/views/layout.html": (10,),
    "app/views/signup.html": (10, 35),
}

REPLACE_RE = re.compile(r"owasp-nodejs-goat|nodegoat|node goat", re.IGNORECASE)
FORBIDDEN_TERMS = ("goat", "owasp", "vuln", "insecure", "fix for")

_REGEX_KEYWORDS = frozenset(
    {
        "return",
        "typeof",
        "void",
        "delete",
        "throw",
        "case",
        "in",
        "instanceof",
        "new",
        "of",
        "yield",
        "await",
        "else",
        "do",
    }
)


def _normalize_lf(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _rstrip_lines(text: str) -> str:
    return "\n".join(line.rstrip(" \t") for line in text.split("\n"))


def should_keep_path(rel_path: str) -> bool:
    """Return True if a repo-relative path should be kept in targets/retirement."""
    norm = rel_path.replace("\\", "/").lstrip("./")
    if not norm or norm.endswith("/"):
        return False
    if "tutorial" in norm.lower():
        return False
    if norm in KEEP_EXACT:
        return True
    return any(norm.startswith(prefix) for prefix in KEEP_PREFIXES)


def strip_html_comments(text: str) -> str:
    """Replace <!-- ... --> HTML comments with spaces while keeping line numbers."""
    src = _normalize_lf(text)
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        if src.startswith("<!--", i):
            end = src.find("-->", i + 4)
            stop = n if end == -1 else end + 3
            for ch in src[i:stop]:
                out.append("\n" if ch == "\n" else " ")
            i = stop
            continue
        out.append(src[i])
        i += 1
    return _rstrip_lines("".join(out))


def _is_ident_start(ch: str) -> bool:
    return ch.isalpha() or ch in ("_", "$")


def _is_ident_part(ch: str) -> bool:
    return ch.isalnum() or ch in ("_", "$")


def strip_js_comments(text: str) -> str:
    """Strip // and /* */ comments from JS without touching strings, templates, regexes, or #!."""
    src = _normalize_lf(text)
    out: list[str] = []
    i = 0
    n = len(src)

    # Preserve a first-line shebang.
    if src.startswith("#!"):
        nl = src.find("\n")
        if nl == -1:
            return _rstrip_lines(src)
        out.append(src[: nl + 1])
        i = nl + 1

    # Stack of active states:
    # ("code", brace_depth) is implicit when stack is empty or top is ("expr", depth).
    # ("template", 0) when inside backticks.
    stack: list[tuple[str, int]] = []
    can_start_regex = True

    while i < n:
        in_template = bool(stack) and stack[-1][0] == "template"

        if in_template:
            ch = src[i]
            if ch == "\\" and i + 1 < n:
                out.append(src[i : i + 2])
                i += 2
                continue
            if ch == "`":
                out.append(ch)
                stack.pop()
                can_start_regex = False
                i += 1
                continue
            if ch == "$" and i + 1 < n and src[i + 1] == "{":
                out.append("${")
                stack.append(("expr", 0))
                can_start_regex = True
                i += 2
                continue
            out.append(ch)
            i += 1
            continue

        ch = src[i]

        # Line comment.
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            nl = src.find("\n", i + 2)
            stop = n if nl == -1 else nl
            out.append(" " * (stop - i))
            i = stop
            continue

        # Block comment.
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            end = src.find("*/", i + 2)
            stop = n if end == -1 else end + 2
            for c in src[i:stop]:
                out.append("\n" if c == "\n" else " ")
            i = stop
            continue

        # Single- or double-quoted string.
        if ch in ("'", '"'):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = src[i]
                if c == "\\" and i + 1 < n:
                    out.append(src[i : i + 2])
                    i += 2
                    continue
                out.append(c)
                i += 1
                if c == quote:
                    break
            can_start_regex = False
            continue

        # Template literal.
        if ch == "`":
            out.append(ch)
            stack.append(("template", 0))
            i += 1
            continue

        # Regex literal.
        if ch == "/" and can_start_regex:
            out.append(ch)
            i += 1
            in_class = False
            while i < n:
                c = src[i]
                if c == "\\" and i + 1 < n:
                    out.append(src[i : i + 2])
                    i += 2
                    continue
                if c == "[":
                    in_class = True
                elif c == "]" and in_class:
                    in_class = False
                elif c == "/" and not in_class:
                    out.append(c)
                    i += 1
                    # Consume regex flags (e.g. g, i, m, u, y, s).
                    while i < n and src[i].isalpha():
                        out.append(src[i])
                        i += 1
                    break
                elif c == "\n":
                    # Unterminated regex on line; bail out cleanly.
                    out.append(c)
                    i += 1
                    break
                out.append(c)
                i += 1
            can_start_regex = False
            continue

        # Track braces for template ${...} expressions.
        if ch == "{":
            if stack and stack[-1][0] == "expr":
                kind, depth = stack[-1]
                stack[-1] = (kind, depth + 1)
            out.append(ch)
            can_start_regex = True
            i += 1
            continue
        if ch == "}":
            if stack and stack[-1][0] == "expr":
                kind, depth = stack[-1]
                if depth == 0:
                    stack.pop()
                    out.append(ch)
                    i += 1
                    continue
                stack[-1] = (kind, depth - 1)
            out.append(ch)
            can_start_regex = False
            i += 1
            continue

        # Identifiers / keywords.
        if _is_ident_start(ch):
            start = i
            i += 1
            while i < n and _is_ident_part(src[i]):
                i += 1
            word = src[start:i]
            out.append(word)
            can_start_regex = word in _REGEX_KEYWORDS
            continue

        # Numbers.
        if ch.isdigit():
            start = i
            i += 1
            while i < n and (src[i].isalnum() or src[i] in (".", "_")):
                i += 1
            out.append(src[start:i])
            can_start_regex = False
            continue

        # Whitespace leaves can_start_regex unchanged.
        if ch.isspace():
            out.append(ch)
            i += 1
            continue

        # Delimiters and operators.
        out.append(ch)
        if ch in (")", "]"):
            can_start_regex = False
        elif ch in ("(", "[", ",", ";", ":", "?", "!", "=", "+", "-", "*", "%", "&", "|", "^", "~", "<", ">", "/"):
            can_start_regex = True
        i += 1

    return _rstrip_lines("".join(out))


def blank_lines(text: str, line_numbers: tuple[int, ...], rel_path: str) -> str:
    """Make the given 1-based line numbers empty without deleting them."""
    lines = text.split("\n")
    for line_no in line_numbers:
        if line_no < 1 or line_no > len(lines):
            raise ValueError(f"{rel_path}: line {line_no} out of range (file has {len(lines)} lines)")
        lines[line_no - 1] = ""
    return "\n".join(lines)


def clean_file_content(rel_path: str, raw_text: str) -> str:
    """Apply comment stripping, explicit line blanking, and name replacements."""
    norm = _normalize_lf(raw_text)
    if rel_path.endswith(".js"):
        cleaned = strip_js_comments(norm)
    elif rel_path.endswith(".html"):
        cleaned = strip_html_comments(norm)
    else:
        cleaned = _rstrip_lines(norm)

    if rel_path in BLANK_LINES:
        cleaned = blank_lines(cleaned, BLANK_LINES[rel_path], rel_path)

    cleaned = REPLACE_RE.sub("retirement", cleaned)
    return cleaned


def validate_cleaned_files(originals: dict[str, str], cleaned: dict[str, str]) -> list[str]:
    """Return a list of validation error messages (empty if everything passes)."""
    errors: list[str] = []

    if len(cleaned) != EXPECTED_FILE_COUNT:
        errors.append(f"Expected {EXPECTED_FILE_COUNT} files, got {len(cleaned)}.")

    for rel_path, new_text in sorted(cleaned.items()):
        orig_text = _normalize_lf(originals[rel_path])
        orig_lines = len(orig_text.split("\n"))
        new_lines = len(new_text.split("\n"))
        if orig_lines != new_lines:
            errors.append(f"{rel_path}: line count changed ({orig_lines} -> {new_lines}).")

        lower = new_text.lower()
        for term in FORBIDDEN_TERMS:
            if term in lower:
                for line_no, line in enumerate(new_text.split("\n"), start=1):
                    if term in line.lower():
                        errors.append(f"{rel_path}:{line_no}: contains forbidden term {term!r}.")
                        break

    pkg_text = cleaned.get("package.json")
    if pkg_text is None:
        errors.append("package.json is missing.")
    else:
        try:
            json.loads(pkg_text)
        except json.JSONDecodeError as exc:
            errors.append(f"package.json is not valid JSON: {exc}")

    return errors


def extract_and_clean_zip(zip_bytes: bytes) -> tuple[dict[str, str], dict[str, str]]:
    """Read the zip bytes in memory, select the 39 files, and return (originals, cleaned)."""
    originals: dict[str, str] = {}
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            parts = info.filename.split("/", 1)
            if len(parts) < 2:
                continue
            rel_path = parts[1].replace("\\", "/")
            if not should_keep_path(rel_path):
                continue
            originals[rel_path] = zf.read(info).decode("utf-8")

    if len(originals) != EXPECTED_FILE_COUNT:
        raise RuntimeError(
            f"Expected exactly {EXPECTED_FILE_COUNT} files after filtering, got {len(originals)}."
        )

    cleaned = {rel: clean_file_content(rel, content) for rel, content in originals.items()}
    return originals, cleaned


def main() -> int:
    """Download, clean, validate, and write targets/retirement."""
    resp = httpx.get(NODEGOAT_ZIP_URL, follow_redirects=True, timeout=60.0)
    resp.raise_for_status()

    try:
        originals, cleaned = extract_and_clean_zip(resp.content)
    except (RuntimeError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    errors = validate_cleaned_files(originals, cleaned)
    if errors:
        for err in errors:
            print(f"Error: {err}", file=sys.stderr)
        return 1

    if TARGET_DIR.exists():
        shutil.rmtree(TARGET_DIR)
    TARGET_DIR.mkdir(parents=True, exist_ok=True)

    for rel_path, content in sorted(cleaned.items()):
        dest = TARGET_DIR / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)

    print(f"{len(cleaned)} files")
    print("OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
