"""Read-only file inspection tools scoped to a target directory."""

from __future__ import annotations

import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
from typing import Any, Sequence

MAX_LIST_FILES = 300
MAX_READ_LINES = 200
MAX_GREP_HITS = 50
BINARY_SNIFF_BYTES = 8192

EXCLUDED_DIRS = frozenset(
    {
        "node_modules",
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        "coverage",
    }
)

EXCLUDED_FILE_NAMES = frozenset(
    {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
    }
)

EXCLUDED_FILE_SUFFIXES = (
    ".db",
    ".sqlite",
    ".sqlite3",
    ".db-journal",
    ".db-wal",
    ".db-shm",
)

DEFAULT_VULN_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "known_vulns.json"

_REQ_PIN_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*==\s*([^\s;#]+)")


def _is_binary_file(path: Path) -> bool:
    """Return True if the file contains a null byte in its first 8 KiB."""
    try:
        with path.open("rb") as fh:
            chunk = fh.read(BINARY_SNIFF_BYTES)
    except OSError:
        return False
    return b"\x00" in chunk


def is_excluded_path(rel_posix: str, file_path: Path | None = None) -> bool:
    """Return True if a repo-relative path or file must be hidden by the sandbox."""
    parts = PurePosixPath(rel_posix.replace("\\", "/")).parts
    if any(part in EXCLUDED_DIRS for part in parts):
        return True

    if parts:
        name = parts[-1].lower()
        if name == ".env" or (name.startswith(".env.") and name != ".env.example"):
            return True
        if name in EXCLUDED_FILE_NAMES:
            return True
        if name.endswith(EXCLUDED_FILE_SUFFIXES):
            return True

    if file_path is not None and file_path.is_file() and _is_binary_file(file_path):
        return True

    return False


class SandboxError(PermissionError):
    """Raised when a path escapes the sandbox root or configured scope."""


def _validate_relative_input(rel_path: str) -> str:
    if not rel_path or not rel_path.strip():
        raise SandboxError("Path must be non-empty.")
    if rel_path.startswith(("/", "\\")):
        raise SandboxError(f"Absolute paths are not allowed: {rel_path!r}")
    if PureWindowsPath(rel_path).drive:
        raise SandboxError(f"Drive-letter paths are not allowed: {rel_path!r}")
    parts = re.split(r"[\\/]+", rel_path)
    if ".." in parts:
        raise SandboxError(f"Parent traversal ('..') is not allowed: {rel_path!r}")
    return rel_path


class Sandbox:
    """Read-only filesystem boundary enforcing root and optional scope restrictions."""

    def __init__(self, root: str | Path, scope: Sequence[str] | None = None) -> None:
        resolved_root = Path(root).resolve()
        if not resolved_root.is_dir():
            raise ValueError(f"Sandbox root does not exist or is not a directory: {resolved_root}")
        self.root: Path = resolved_root
        self.scope: tuple[str, ...] = tuple(
            self._normalize_scope_entry(entry) for entry in (scope or ()) if entry.strip()
        )

    def _normalize_scope_entry(self, entry: str) -> str:
        _validate_relative_input(entry)
        normalized = PurePosixPath(entry.replace("\\", "/")).as_posix().strip("/")
        if not normalized or normalized == ".":
            raise SandboxError(f"Invalid scope entry: {entry!r}")
        return normalized

    def is_in_scope(self, rel_posix: str) -> bool:
        """Return True if a normalized repo-relative path falls within `self.scope`."""
        if not self.scope:
            return True
        return any(
            rel_posix == scoped or rel_posix.startswith(scoped + "/")
            for scoped in self.scope
        )

    def resolve_path(self, rel_path: str) -> Path:
        """Resolve `rel_path` inside `self.root`, rejecting escapes and out-of-scope paths."""
        _validate_relative_input(rel_path)
        candidate = (self.root / rel_path).resolve()
        if not candidate.is_relative_to(self.root):
            raise SandboxError(f"Path escapes sandbox root: {rel_path!r}")

        rel_posix = candidate.relative_to(self.root).as_posix()
        if rel_posix != ".":
            if not self.is_in_scope(rel_posix):
                raise SandboxError(f"Path is outside configured scope: {rel_path!r}")
            if is_excluded_path(rel_posix, candidate):
                raise SandboxError(f"Path is excluded from sandbox: {rel_path!r}")
        return candidate


def _iter_scoped_files(sandbox: Sandbox, start_dir: Path | None = None) -> list[tuple[str, Path]]:
    """Collect sorted (repo_relative_posix, resolved_path) pairs inside the sandbox."""
    base = start_dir if start_dir is not None else sandbox.root
    results: list[tuple[str, Path]] = []

    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        # Skip excluded folders and symlinked subdirectories without walking into them.
        dirnames[:] = [
            d
            for d in sorted(dirnames)
            if d not in EXCLUDED_DIRS and not (Path(dirpath) / d).is_symlink()
        ]
        for filename in sorted(filenames):
            file_path = Path(dirpath) / filename
            if file_path.is_symlink():
                resolved = file_path.resolve()
                if not resolved.is_relative_to(sandbox.root):
                    continue
                target_path = resolved
            else:
                target_path = file_path.resolve()
                if not target_path.is_relative_to(sandbox.root):
                    continue

            if not target_path.is_file():
                continue

            rel_posix = file_path.relative_to(sandbox.root).as_posix()
            if not sandbox.is_in_scope(rel_posix):
                continue
            if is_excluded_path(rel_posix, target_path):
                continue
            results.append((rel_posix, target_path))

    results.sort(key=lambda item: item[0])
    return results


def list_files(sandbox: Sandbox) -> list[str]:
    """List repo-relative file paths within the sandbox scope (max 300 plus omission notice)."""
    files = _iter_scoped_files(sandbox)
    paths = [rel_posix for rel_posix, _ in files]
    if len(paths) > MAX_LIST_FILES:
        omitted = len(paths) - MAX_LIST_FILES
        return [
            *paths[:MAX_LIST_FILES],
            f"... ({omitted} more files omitted)",
        ]
    return paths


def read_file(sandbox: Sandbox, path: str, start: int = 1, end: int = 200) -> str:
    """Read lines `[start, end]` from `path` with line numbers (max 200 lines per call)."""
    if start < 1:
        raise ValueError(f"start must be >= 1, got {start}")
    if end < start:
        raise ValueError(f"end ({end}) must be >= start ({start})")

    resolved = sandbox.resolve_path(path)
    if not resolved.is_file():
        raise FileNotFoundError(f"File not found: {path!r}")

    clamped_end = min(end, start + MAX_READ_LINES - 1)
    text = resolved.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()

    selected = lines[start - 1 : clamped_end]
    return "\n".join(
        f"{lineno}| {line}"
        for lineno, line in enumerate(selected, start=start)
    )


def grep_code(sandbox: Sandbox, pattern: str, path: str | None = None) -> list[str]:
    """Search files in scope for regex `pattern`, returning `'file:line: text'` (max 50 hits)."""
    try:
        regex = re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"Invalid regex pattern {pattern!r}: {exc}") from exc

    if path is not None:
        resolved = sandbox.resolve_path(path)
        if resolved.is_file():
            rel_posix = resolved.relative_to(sandbox.root).as_posix()
            targets = [(rel_posix, resolved)]
        elif resolved.is_dir():
            targets = _iter_scoped_files(sandbox, start_dir=resolved)
        else:
            raise FileNotFoundError(f"Path not found: {path!r}")
    else:
        targets = _iter_scoped_files(sandbox)

    hits: list[str] = []
    for rel_posix, file_path in targets:
        text = file_path.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            if regex.search(line):
                hits.append(f"{rel_posix}:{lineno}: {line.rstrip()}")
                if len(hits) >= MAX_GREP_HITS:
                    return hits
    return hits


def _load_vuln_db(vuln_db_path: str | Path | None = None) -> dict[str, Any]:
    db_path = Path(vuln_db_path) if vuln_db_path is not None else DEFAULT_VULN_DB_PATH
    if not db_path.is_file():
        raise FileNotFoundError(f"Vulnerability database not found: {db_path}")
    return json.loads(db_path.read_text(encoding="utf-8"))


def check_dependencies(
    sandbox: Sandbox,
    manifest_path: str,
    vuln_db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Check pinned dependencies in package.json or requirements.txt against local CVE data."""
    resolved = sandbox.resolve_path(manifest_path)
    if not resolved.is_file():
        raise FileNotFoundError(f"Manifest file not found: {manifest_path!r}")

    db = _load_vuln_db(vuln_db_path)
    filename = resolved.name.lower()
    findings: list[dict[str, Any]] = []

    if filename == "package.json":
        data = json.loads(resolved.read_text(encoding="utf-8"))
        npm_db: dict[str, dict[str, list[dict[str, Any]]]] = db.get("npm", {})
        for section in ("dependencies", "devDependencies"):
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for pkg, version in deps.items():
                if not isinstance(version, str):
                    continue
                vulns = npm_db.get(pkg, {}).get(version)
                if not vulns:
                    vulns = npm_db.get(pkg.lower(), {}).get(version)
                if vulns:
                    findings.append(
                        {
                            "ecosystem": "npm",
                            "package": pkg,
                            "version": version,
                            "vulnerabilities": vulns,
                        }
                    )
    elif filename == "requirements.txt":
        pypi_db: dict[str, dict[str, list[dict[str, Any]]]] = db.get("pypi", {})
        for raw_line in resolved.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            match = _REQ_PIN_RE.match(line)
            if not match:
                continue
            pkg, version = match.group(1), match.group(2)
            vulns = pypi_db.get(pkg.lower(), {}).get(version)
            if vulns:
                findings.append(
                    {
                        "ecosystem": "pypi",
                        "package": pkg,
                        "version": version,
                        "vulnerabilities": vulns,
                    }
                )
    else:
        raise ValueError(
            f"Unsupported manifest file {resolved.name!r}; expected package.json or requirements.txt"
        )

    return findings


TOOL_SPECS: list[dict[str, Any]] = [
    {
        "name": "list_files",
        "description": "List repo-relative file paths within the target scope (max 300).",
        "parameters": {
            "type": "object",
            "properties": {},
            "required": [],
        },
    },
    {
        "name": "read_file",
        "description": "Read a file inside the target with line numbers (max 200 lines per call).",
        "parameters": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Repo-relative path to the file to read.",
                },
                "start": {
                    "type": "integer",
                    "description": "1-based starting line number (default 1).",
                    "default": 1,
                },
                "end": {
                    "type": "integer",
                    "description": "1-based inclusive ending line number (default 200).",
                    "default": 200,
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "grep_code",
        "description": "Search scoped files using a regular expression, returning 'file:line: text' (max 50 hits).",
        "parameters": {
            "type": "object",
            "properties": {
                "pattern": {
                    "type": "string",
                    "description": "Regular expression pattern to search for.",
                },
                "path": {
                    "type": "string",
                    "description": "Optional repo-relative file or directory path to narrow the search.",
                },
            },
            "required": ["pattern"],
        },
    },
    {
        "name": "check_dependencies",
        "description": "Check pinned dependencies in package.json or requirements.txt against the local vulnerability database.",
        "parameters": {
            "type": "object",
            "properties": {
                "manifest_path": {
                    "type": "string",
                    "description": "Repo-relative path to package.json or requirements.txt.",
                },
            },
            "required": ["manifest_path"],
        },
    },
]
