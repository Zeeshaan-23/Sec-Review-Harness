"""Pydantic schemas for structured findings, ground-truth tasks, and output parsing."""

from __future__ import annotations

from enum import StrEnum
import json
from pathlib import Path, PureWindowsPath
import re
from typing import Annotated, Any, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    Field,
    ValidationError,
    model_validator,
)
import yaml


class VulnClass(StrEnum):
    """The 14 fixed vulnerability classes defined in docs/SCORING.md."""

    CLIENT_TRUSTED_VALUE = "client_trusted_value"
    SQL_INJECTION = "sql_injection"
    NOSQL_INJECTION = "nosql_injection"
    CODE_INJECTION = "code_injection"
    XSS = "xss"
    BROKEN_ACCESS_CONTROL = "broken_access_control"
    MISSING_AUTH = "missing_auth"
    MISSING_RATE_LIMIT = "missing_rate_limit"
    HARDCODED_SECRET = "hardcoded_secret"
    INSECURE_SESSION_OR_JWT = "insecure_session_or_jwt"
    PATH_TRAVERSAL = "path_traversal"
    SSRF = "ssrf"
    OPEN_REDIRECT = "open_redirect"
    VULNERABLE_DEPENDENCY = "vulnerable_dependency"


class Severity(StrEnum):
    """Allowed severity levels for a finding."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


def _validate_non_empty(value: str) -> str:
    if not value.strip():
        raise ValueError("must be a non-empty string")
    return value


def _validate_repo_relative_path(value: str) -> str:
    if not value or not value.strip():
        raise ValueError("path must be non-empty")
    if value.startswith(("/", "\\")):
        raise ValueError(f"path must be repo-relative, not rooted: {value!r}")
    if PureWindowsPath(value).drive:
        raise ValueError(f"path must not contain a drive letter: {value!r}")
    parts = re.split(r"[\\/]+", value)
    if ".." in parts:
        raise ValueError(f"path must not contain '..': {value!r}")
    return value


def _validate_positive_line(value: int) -> int:
    if isinstance(value, bool) or value < 1:
        raise ValueError(f"line number must be an integer >= 1, got {value!r}")
    return value


NonEmptyStr = Annotated[str, AfterValidator(_validate_non_empty)]
RepoPath = Annotated[str, AfterValidator(_validate_repo_relative_path)]
LineNumber = Annotated[int, Field(ge=1), AfterValidator(_validate_positive_line)]


class _LocationMixin(BaseModel):
    """Shared file and line-range fields with cross-field validation."""

    file: RepoPath
    line_start: LineNumber
    line_end: LineNumber

    @model_validator(mode="after")
    def _check_line_order(self) -> _LocationMixin:
        if self.line_start > self.line_end:
            raise ValueError(
                f"line_start ({self.line_start}) must be <= line_end ({self.line_end})"
            )
        return self


class Finding(_LocationMixin):
    """A single security finding reported by the agent."""

    vuln_class: VulnClass
    evidence: NonEmptyStr
    severity: Severity
    explanation: NonEmptyStr


class MergedFinding(Finding):
    """One bug reported at several places. `repeats` holds the other reports of it."""

    repeats: list[Finding] = Field(default_factory=list)


def load_finding(data: dict[str, Any]) -> Finding:
    """Load a saved finding, which may hold repeats of the same bug."""
    return (MergedFinding if "repeats" in data else Finding)(**data)


class BugLocation(_LocationMixin):
    """An additional valid file and line range for a ground-truth bug."""


class GroundTruthBug(_LocationMixin):
    """A known vulnerability in a benchmark target."""

    id: NonEmptyStr
    vuln_class: VulnClass
    also_at: list[BugLocation] = Field(default_factory=list)


class Task(BaseModel):
    """A benchmark task loaded from YAML."""

    id: NonEmptyStr
    split: Literal["dev", "heldout"]
    target: RepoPath
    scope: list[RepoPath] = Field(default_factory=list)
    ground_truth: list[GroundTruthBug] = Field(default_factory=list)


class DroppedFinding(BaseModel):
    """Record of an individual finding dropped during parsing."""

    index: int
    raw: Any
    reason: str


class ParseResult(BaseModel):
    """Result of parsing a raw model reply into validated findings."""

    findings: list[Finding] = Field(default_factory=list)
    dropped: list[DroppedFinding] = Field(default_factory=list)
    bad_json: bool = False
    repaired: bool = False
    error: str | None = None


def load_task(path: str | Path) -> Task:
    """Load a single YAML task file into a Task, naming the file on any error."""
    task_path = Path(path)
    try:
        raw_text = task_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"Failed to read task file '{task_path}': {exc}") from exc

    try:
        data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise ValueError(f"Malformed YAML in task file '{task_path}': {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError(
            f"Malformed task file '{task_path}': expected a YAML mapping at top level"
        )

    try:
        return Task.model_validate(data)
    except ValidationError as exc:
        raise ValueError(f"Invalid task schema in '{task_path}': {exc}") from exc


def load_tasks(folder: str | Path) -> list[Task]:
    """Load all YAML task files in a folder and reject duplicate task IDs."""
    folder_path = Path(folder)
    if not folder_path.is_dir():
        raise ValueError(f"Task folder does not exist or is not a directory: '{folder_path}'")

    yaml_files = sorted(
        p
        for p in folder_path.iterdir()
        if p.is_file() and p.suffix.lower() in {".yaml", ".yml"}
    )

    tasks: list[Task] = []
    seen_ids: dict[str, Path] = {}
    for file_path in yaml_files:
        task = load_task(file_path)
        if task.id in seen_ids:
            raise ValueError(
                f"Duplicate task id {task.id!r} in '{file_path}' "
                f"(already defined in '{seen_ids[task.id]}')"
            )
        seen_ids[task.id] = file_path
        tasks.append(task)

    return tasks


_CODE_BLOCK_RE = re.compile(r"```(?:json)?\s*\n?([\s\S]*?)\n?```", re.IGNORECASE)
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_VALID_ESCAPES = frozenset('"\\/bfnrt')


def _repair_invalid_json_escapes(text: str) -> str:
    """Double invalid backslashes inside JSON strings, preserving valid escapes and pairs."""
    out: list[str] = []
    in_string = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if not in_string:
            out.append(ch)
            if ch == '"':
                in_string = True
            i += 1
            continue

        if ch == '"':
            out.append(ch)
            in_string = False
            i += 1
            continue

        if ch == "\\":
            if i + 1 >= n:
                out.append("\\\\")
                i += 1
                continue
            nxt = text[i + 1]
            if nxt in _VALID_ESCAPES:
                out.append(ch)
                out.append(nxt)
                i += 2
                continue
            if nxt == "u" and i + 6 <= n and all(c in _HEX_DIGITS for c in text[i + 2 : i + 6]):
                out.append(text[i : i + 6])
                i += 6
                continue
            out.append("\\\\")
            i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def _extract_json_text(text: str) -> str:
    stripped = text.strip()
    match = _CODE_BLOCK_RE.fullmatch(stripped)
    if match:
        return match.group(1).strip()
    search = _CODE_BLOCK_RE.search(stripped)
    if search and not stripped.startswith("["):
        return search.group(1).strip()
    return stripped


def parse_findings(text: str) -> ParseResult:
    """Parse a raw model reply into validated Finding objects.

    Tolerates replies wrapped in a ```json code block. If json.loads fails,
    retries once after doubling invalid backslash escapes inside JSON strings.
    Drops invalid individual findings with a recorded reason, and sets
    bad_json=True if the reply is not a valid JSON list.
    """
    candidate = _extract_json_text(text)
    repaired = False
    try:
        parsed = json.loads(candidate)
    except json.JSONDecodeError as exc:
        repaired_candidate = _repair_invalid_json_escapes(candidate)
        try:
            parsed = json.loads(repaired_candidate)
            repaired = True
        except json.JSONDecodeError:
            return ParseResult(bad_json=True, error=f"Invalid JSON: {exc}")

    if not isinstance(parsed, list):
        return ParseResult(
            bad_json=True,
            error=f"Expected a JSON list of findings, got {type(parsed).__name__}",
        )

    findings: list[Finding] = []
    dropped: list[DroppedFinding] = []
    for idx, item in enumerate(parsed):
        try:
            findings.append(Finding.model_validate(item))
        except ValidationError as exc:
            dropped.append(DroppedFinding(index=idx, raw=item, reason=str(exc)))

    return ParseResult(findings=findings, dropped=dropped, repaired=repaired)
