"""Scoring metrics comparing predicted findings against ground truth."""

from __future__ import annotations

from collections import defaultdict
from pathlib import PurePosixPath
from typing import Sequence

from pydantic import BaseModel, Field

from agent.schema import Finding, GroundTruthBug, VulnClass

LINE_WINDOW = 5


class ClassScore(BaseModel):
    """Scoring metrics for a single vulnerability class."""

    tp: int = 0
    fp: int = 0
    near_miss: int = 0
    duplicates: int = 0
    misses: int = 0
    precision: float | None = None
    recall: float | None = None


class Score(BaseModel):
    """Aggregate and per-class scoring metrics for one evaluation run."""

    tp: int = 0
    fp: int = 0
    near_miss: int = 0
    duplicates: int = 0
    misses: int = 0
    precision: float | None = None
    recall: float | None = None
    per_class: dict[VulnClass, ClassScore] = Field(default_factory=dict)


def _normalize_path(path: str) -> str:
    """Normalize a repo-relative path for cross-platform comparison."""
    return PurePosixPath(path.replace("\\", "/")).as_posix()


def _overlaps_window(
    finding: Finding,
    bug: GroundTruthBug,
    window: int = LINE_WINDOW,
) -> bool:
    """Return True if finding lines overlap bug lines widened by `window` on each side."""
    window_start = max(1, bug.line_start - window)
    window_end = bug.line_end + window
    return finding.line_start <= window_end and finding.line_end >= window_start


def _line_distance(finding: Finding, bug: GroundTruthBug) -> tuple[int, float]:
    """Return (range_gap, midpoint_distance) between a finding and a ground-truth bug."""
    if finding.line_end < bug.line_start:
        gap = bug.line_start - finding.line_end
    elif bug.line_end < finding.line_start:
        gap = finding.line_start - bug.line_end
    else:
        gap = 0

    finding_mid = (finding.line_start + finding.line_end) / 2.0
    bug_mid = (bug.line_start + bug.line_end) / 2.0
    return (gap, abs(finding_mid - bug_mid))


def _compute_precision(tp: int, fp: int, num_findings: int) -> float | None:
    if num_findings == 0 or (tp + fp) == 0:
        return None
    return tp / (tp + fp)


def _compute_recall(tp: int, num_ground_truth: int) -> float | None:
    if num_ground_truth == 0:
        return None
    return tp / num_ground_truth


def score(
    findings: Sequence[Finding],
    ground_truth: Sequence[GroundTruthBug],
) -> Score:
    """Score predicted findings against ground-truth bugs per docs/SCORING.md."""
    norm_finding_files = [_normalize_path(f.file) for f in findings]
    norm_bug_files = [_normalize_path(b.file) for b in ground_truth]

    # Collect all valid TP candidate pairs and sort by closest line distance first.
    candidates: list[tuple[tuple[int, float], int, int]] = []
    for f_idx, finding in enumerate(findings):
        for b_idx, bug in enumerate(ground_truth):
            if (
                finding.vuln_class == bug.vuln_class
                and norm_finding_files[f_idx] == norm_bug_files[b_idx]
                and _overlaps_window(finding, bug)
            ):
                candidates.append((_line_distance(finding, bug), f_idx, b_idx))

    candidates.sort(key=lambda item: (item[0], item[1], item[2]))

    matched_findings: set[int] = set()
    matched_bugs: set[int] = set()
    for _, f_idx, b_idx in candidates:
        if f_idx in matched_findings or b_idx in matched_bugs:
            continue
        matched_findings.add(f_idx)
        matched_bugs.add(b_idx)

    tp = len(matched_bugs)
    duplicates = 0
    near_miss = 0
    fp = 0

    class_counts: dict[VulnClass, dict[str, int]] = defaultdict(
        lambda: {"tp": 0, "fp": 0, "near_miss": 0, "duplicates": 0, "misses": 0, "findings": 0, "gt": 0}
    )

    for b_idx, bug in enumerate(ground_truth):
        class_counts[bug.vuln_class]["gt"] += 1
        if b_idx in matched_bugs:
            class_counts[bug.vuln_class]["tp"] += 1
        else:
            class_counts[bug.vuln_class]["misses"] += 1

    for f_idx, finding in enumerate(findings):
        vclass = finding.vuln_class
        class_counts[vclass]["findings"] += 1

        if f_idx in matched_findings:
            continue

        # Duplicate: matches an already-matched bug (same class, file, overlapping window).
        is_duplicate = any(
            b_idx in matched_bugs
            and finding.vuln_class == ground_truth[b_idx].vuln_class
            and norm_finding_files[f_idx] == norm_bug_files[b_idx]
            and _overlaps_window(finding, ground_truth[b_idx])
            for b_idx in range(len(ground_truth))
        )
        if is_duplicate:
            duplicates += 1
            class_counts[vclass]["duplicates"] += 1
            continue

        # Near miss: same file + overlapping window (different class), OR same class + file (outside window).
        is_near_miss = any(
            norm_finding_files[f_idx] == norm_bug_files[b_idx]
            and (
                _overlaps_window(finding, ground_truth[b_idx])
                or finding.vuln_class == ground_truth[b_idx].vuln_class
            )
            for b_idx in range(len(ground_truth))
        )
        if is_near_miss:
            near_miss += 1
            class_counts[vclass]["near_miss"] += 1
            continue

        fp += 1
        class_counts[vclass]["fp"] += 1

    misses = len(ground_truth) - tp

    per_class: dict[VulnClass, ClassScore] = {}
    for vclass in VulnClass:
        if vclass not in class_counts:
            continue
        c = class_counts[vclass]
        per_class[vclass] = ClassScore(
            tp=c["tp"],
            fp=c["fp"],
            near_miss=c["near_miss"],
            duplicates=c["duplicates"],
            misses=c["misses"],
            precision=_compute_precision(c["tp"], c["fp"], c["findings"]),
            recall=_compute_recall(c["tp"], c["gt"]),
        )

    return Score(
        tp=tp,
        fp=fp,
        near_miss=near_miss,
        duplicates=duplicates,
        misses=misses,
        precision=_compute_precision(tp, fp, len(findings)),
        recall=_compute_recall(tp, len(ground_truth)),
        per_class=per_class,
    )
