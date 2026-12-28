"""Scoring metrics comparing predicted findings against ground truth."""

from __future__ import annotations

from collections import defaultdict
from pathlib import PurePosixPath
from typing import Sequence

from pydantic import BaseModel, Field

from agent.schema import Finding, GroundTruthBug, MergedFinding, VulnClass, _LocationMixin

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


def _bug_places(bug: GroundTruthBug) -> list[_LocationMixin]:
    """Return a bug's main location plus any additional places in also_at."""
    return [bug, *bug.also_at]


def _finding_places(finding: Finding) -> list[Finding]:
    """Return a finding plus the other reports merged into it, each with its own class."""
    return [finding, *(finding.repeats if isinstance(finding, MergedFinding) else [])]


def _overlaps_window(
    finding: Finding,
    place: _LocationMixin,
    window: int = LINE_WINDOW,
) -> bool:
    """Return True if finding lines overlap place lines widened by `window` on each side."""
    window_start = max(1, place.line_start - window)
    window_end = place.line_end + window
    return finding.line_start <= window_end and finding.line_end >= window_start


def _line_distance(finding: Finding, place: _LocationMixin) -> tuple[int, float]:
    """Return (range_gap, midpoint_distance) between a finding and a bug place."""
    if finding.line_end < place.line_start:
        gap = place.line_start - finding.line_end
    elif place.line_end < finding.line_start:
        gap = finding.line_start - place.line_end
    else:
        gap = 0

    finding_mid = (finding.line_start + finding.line_end) / 2.0
    place_mid = (place.line_start + place.line_end) / 2.0
    return (gap, abs(finding_mid - place_mid))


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
    finding_places = [
        [(_normalize_path(place.file), place) for place in _finding_places(finding)]
        for finding in findings
    ]
    bug_places_by_idx: list[list[tuple[str, _LocationMixin]]] = [
        [(_normalize_path(place.file), place) for place in _bug_places(bug)]
        for bug in ground_truth
    ]

    # Collect all valid TP candidate pairs sorted by smallest line distance across matching places.
    candidates: list[tuple[tuple[int, float], int, int]] = []
    for f_idx in range(len(findings)):
        for b_idx, bug in enumerate(ground_truth):
            matching_distances = [
                _line_distance(reported, place)
                for f_file, reported in finding_places[f_idx]
                for p_file, place in bug_places_by_idx[b_idx]
                if reported.vuln_class == bug.vuln_class
                and f_file == p_file
                and _overlaps_window(reported, place)
            ]
            if matching_distances:
                candidates.append((min(matching_distances), f_idx, b_idx))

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

        # Duplicate: matches any place of an already-matched bug (same class, file, overlapping window).
        is_duplicate = any(
            b_idx in matched_bugs
            and reported.vuln_class == ground_truth[b_idx].vuln_class
            and f_file == p_file
            and _overlaps_window(reported, place)
            for f_file, reported in finding_places[f_idx]
            for b_idx in range(len(ground_truth))
            for p_file, place in bug_places_by_idx[b_idx]
        )
        if is_duplicate:
            duplicates += 1
            class_counts[vclass]["duplicates"] += 1
            continue

        # Near miss: matches any place with a different class, OR same class + file outside every window.
        is_near_miss = any(
            f_file == p_file
            and (
                _overlaps_window(reported, place)
                or reported.vuln_class == ground_truth[b_idx].vuln_class
            )
            for f_file, reported in finding_places[f_idx]
            for b_idx in range(len(ground_truth))
            for p_file, place in bug_places_by_idx[b_idx]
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
