"""Deterministic verification of reported findings against the target sandbox."""

from __future__ import annotations

from dataclasses import dataclass

from agent.schema import Finding
from agent.tools import Sandbox, SandboxError

EVIDENCE_WINDOW_PADDING = 3


@dataclass(frozen=True)
class VerifyResult:
    """Outcome of verifying a single finding against the target codebase."""

    ok: bool
    failed_check: str | None = None
    reason: str | None = None


def _normalize_ws(text: str) -> str:
    """Collapse all whitespace runs into single spaces and strip ends."""
    return " ".join(text.split())


def verify(finding: Finding, sandbox: Sandbox) -> VerifyResult:
    """Verify a finding's file path, line range, and evidence against `sandbox`.

    Checks are run in order and the first failure is returned:
    1. `file_exists`: cited file exists and is within the sandbox scope.
    2. `line_range`: `1 <= line_start <= line_end <= len(file_lines)`.
    3. `evidence_match`: normalized `finding.evidence` appears in the cited
       line range widened by 3 lines on each side.
    """
    try:
        resolved = sandbox.resolve_path(finding.file)
    except SandboxError as exc:
        return VerifyResult(
            ok=False,
            failed_check="file_exists",
            reason=f"Cited file {finding.file!r} is outside sandbox scope: {exc}",
        )

    if not resolved.is_file():
        return VerifyResult(
            ok=False,
            failed_check="file_exists",
            reason=f"Cited file {finding.file!r} does not exist",
        )

    lines = resolved.read_text(encoding="utf-8", errors="replace").splitlines()
    total_lines = len(lines)

    if (
        finding.line_start < 1
        or finding.line_end < 1
        or finding.line_start > finding.line_end
        or finding.line_end > total_lines
    ):
        return VerifyResult(
            ok=False,
            failed_check="line_range",
            reason=(
                f"Line range {finding.line_start}-{finding.line_end} is invalid for "
                f"{finding.file!r} ({total_lines} lines)"
            ),
        )

    ev_lines = [_normalize_ws(line) for line in finding.evidence.splitlines()]
    ev_lines = [line for line in ev_lines if line]
    if not ev_lines:
        return VerifyResult(
            ok=False,
            failed_check="evidence_match",
            reason="Evidence string is empty",
        )

    if not any(sum(ch.isalnum() for ch in line) >= 4 for line in ev_lines):
        return VerifyResult(
            ok=False,
            failed_check="evidence_match",
            reason="Evidence must contain at least one line with 4 or more letters or digits",
        )

    norm_evidence = _normalize_ws(finding.evidence)
    window_start = max(1, finding.line_start - EVIDENCE_WINDOW_PADDING)
    window_end = min(total_lines, finding.line_end + EVIDENCE_WINDOW_PADDING)
    raw_window_lines = lines[window_start - 1 : window_end]
    window_text = _normalize_ws("\n".join(raw_window_lines))

    if norm_evidence in window_text:
        return VerifyResult(ok=True)

    window_lines = [_normalize_ws(line) for line in raw_window_lines]
    search_idx = 0
    for ev_line in ev_lines:
        found_idx = -1
        for j in range(search_idx, len(window_lines)):
            if ev_line in window_lines[j]:
                found_idx = j
                break
        if found_idx == -1:
            return VerifyResult(
                ok=False,
                failed_check="evidence_match",
                reason=(
                    f"Evidence line {ev_line!r} not found in lines "
                    f"{window_start}-{window_end} of {finding.file!r}"
                ),
            )
        search_idx = found_idx + 1

    return VerifyResult(ok=True)
